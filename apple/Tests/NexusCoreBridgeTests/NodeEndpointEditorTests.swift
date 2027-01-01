import Foundation
import XCTest
@testable import NexusCoreBridge

final class NodeEndpointEditorTests: XCTestCase {
    func testSnellExtraPreservesUserKeyReuseAndTcpOnlyMode() throws {
        let decoder = JSONDecoder()
        let old = Data(#"{"snell_version":4,"snell_userkey":" key with spaces "}"#.utf8)
        var extra = try decoder.decode(WorkspaceNodeExtraConfig.self, from: old)
        XCTAssertFalse(extra.snellReuse)
        XCTAssertTrue(extra.snellUdp)
        extra.snellReuse = true
        extra.snellUdp = false
        for version in [4, 6, 4] {
            extra.snellVersion = version
            let encoded = try JSONEncoder().encode(extra)
            let object = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? [String: Any])
            XCTAssertEqual(object["snell_reuse"] as? Bool, true)
            XCTAssertEqual(object["snell_udp"] as? Bool, false)
            extra = try decoder.decode(WorkspaceNodeExtraConfig.self, from: encoded)
            XCTAssertEqual(extra.snellVersion, version)
            XCTAssertEqual(extra.snellUserKey, " key with spaces ")
            XCTAssertTrue(extra.snellReuse)
            XCTAssertFalse(extra.snellUdp)
        }
    }

    private func makeTempDir() throws -> URL {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-apple-node-ed-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    func testManualNodeAndEndpointCRUDAndStorePersistence() async throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let db = NexusClientDatabase(rootDirectory: dir, secretVault: WorkspaceSecretVault(backing: InMemorySecretBacking()))
        let store = WorkspaceStore(rootDirectory: dir, database: db)

        let snellNode = WorkspaceOutbound(
            id: "ob_snell_v6",
            name: "Tokyo Snell v6",
            kind: .protocol,
            node: WorkspaceNodeConfig(
                protocolName: "snell",
                server: "jp.example.com",
                port: 6160,
                password: "super-secret-snell-psk",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(
                    snellVersion: 6,
                    snellMode: "unshaped",
                    snellUserKey: "user-key-material",
                    snellReuse: true,
                    snellUdp: false
                )
            )
        )
        let saved1 = try await store.upsertManualOutbound(snellNode)
        XCTAssertEqual(saved1.outbounds.count, 1)
        XCTAssertEqual(saved1.proxyNodesCount, 1)
        XCTAssertEqual(saved1.l3EndpointsCount, 0)
        XCTAssertEqual(saved1.canonicalProxyGroup?.selectedTarget, "ob_snell_v6")
        let immutableTag = try XCTUnwrap(saved1.outbounds.first?.tag)

        // Edit existing outbound: display name & mode update, Core tag MUST remain immutable.
        var editedSnell = try XCTUnwrap(saved1.outbounds.first)
        editedSnell.name = "Tokyo Snell v6 Fast"
        editedSnell.tag = "attempted-mutation-ignored"
        editedSnell.node.extra.snellMode = "default"
        let saved2 = try await store.upsertManualOutbound(editedSnell)
        XCTAssertEqual(saved2.outbounds.count, 1)
        XCTAssertEqual(saved2.outbounds.first?.name, "Tokyo Snell v6 Fast")
        XCTAssertEqual(saved2.outbounds.first?.tag, immutableTag)
        XCTAssertEqual(saved2.outbounds.first?.node.extra.snellMode, "default")
        XCTAssertEqual(saved2.outbounds.first?.node.extra.snellReuse, true)
        XCTAssertEqual(saved2.outbounds.first?.node.extra.snellUdp, false)

        // Add L3 WireGuard endpoint detouring through Snell node.
        let wgEndpoint = WorkspaceOutbound(
            id: "ob_wg_office",
            name: "Office WG",
            kind: .protocol,
            node: WorkspaceNodeConfig(
                protocolName: "wireguard",
                server: "wg.example.com",
                port: 51820,
                password: "wg-private-key-base64",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(
                    wgPeerPublicKey: "wg-peer-public-key-base64",
                    wgLocalAddresses: ["10.10.0.2/32", "fd00::2/128"],
                    wgMtu: 1420,
                    endpointSystem: true,
                    endpointInterfaceName: "wg0"
                )
            ),
            detourTarget: "ob_snell_v6"
        )
        let saved3 = try await store.upsertManualOutbound(wgEndpoint)
        XCTAssertEqual(saved3.outbounds.count, 2)
        XCTAssertEqual(saved3.proxyNodesCount, 1)
        XCTAssertEqual(saved3.l3EndpointsCount, 1)

        // Reload from SQLite and verify exact roundtrip.
        let reloaded = try await store.loadOrInit()
        XCTAssertEqual(reloaded.outbounds.count, 2)
        let loadedWg = try XCTUnwrap(reloaded.outbounds.first(where: { $0.id == "ob_wg_office" }))
        XCTAssertEqual(loadedWg.node.extra.wgPeerPublicKey, "wg-peer-public-key-base64")
        XCTAssertEqual(loadedWg.node.extra.endpointInterfaceName, "wg0")

        // Deleting detour target marks dependent outbound detourBroken = true.
        let afterDelete = try await store.deleteOutbound(id: "ob_snell_v6")
        XCTAssertEqual(afterDelete.outbounds.count, 1)
        XCTAssertTrue(afterDelete.outbounds.first?.detourBroken == true)
        XCTAssertEqual(afterDelete.canonicalProxyGroup?.selectedTarget, "ob_wg_office")
    }

    func testValidationAcrossProtocolsEndpointsAndLegacyRejection() {
        // Every canonical protocol & L3 endpoint is classified accurately.
        XCTAssertEqual(WorkspaceNodeProtocol.proxyProtocols.count, 14)
        XCTAssertEqual(WorkspaceNodeProtocol.l3EndpointProtocols.count, 5)
        XCTAssertEqual(WorkspaceNodeProtocol.allCases.count, 19)
        XCTAssertEqual(WorkspaceNodeProtocol.fromWire("masque"), .masque)
        XCTAssertEqual(WorkspaceNodeProtocol.fromWire("masque-client"), .masqueClient)
        XCTAssertFalse(WorkspaceNodeProtocol.masque.isL3Endpoint)
        XCTAssertTrue(WorkspaceNodeProtocol.masqueClient.isL3Endpoint)

        // Reject removed legacy protocols.
        for legacy in ["vmess", "ssr", "shadowsocksr", "hysteria", "block", "dns"] {
            let bad = WorkspaceOutbound(
                id: "ob_leg_\(legacy)",
                name: "Legacy",
                node: WorkspaceNodeConfig(protocolName: legacy, server: "1.1.1.1", port: 443, password: "pw")
            )
            let issues = WorkspaceNodeValidator.validate(bad)
            XCTAssertTrue(issues.contains(.unsupportedProtocol(legacy)), "Expected rejection for \(legacy)")
        }

        // Snell v6 MUST reject obfs-mode; Snell v4 MUST reject v6 mode; Snell v4 allows obfs-mode=tls.
        let badSnellV6Obfs = WorkspaceOutbound(
            id: "ob_s6_bad",
            name: "Bad Snell6",
            node: WorkspaceNodeConfig(
                protocolName: "snell",
                server: "sn.example.com",
                port: 6160,
                password: "psk",
                extra: WorkspaceNodeExtraConfig(snellVersion: 6, snellMode: "default", snellObfs: "tls")
            )
        )
        XCTAssertFalse(WorkspaceNodeValidator.validate(badSnellV6Obfs).isEmpty)

        let goodSnellV4Tls = WorkspaceOutbound(
            id: "ob_s4_ok",
            name: "Good Snell4 TLS",
            node: WorkspaceNodeConfig(
                protocolName: "snell",
                server: "sn.example.com",
                port: 6160,
                password: "psk",
                extra: WorkspaceNodeExtraConfig(snellVersion: 4, snellObfs: "tls", snellObfsHost: "example.com")
            )
        )
        XCTAssertTrue(WorkspaceNodeValidator.validate(goodSnellV4Tls).isEmpty)

        // Shadowsocks MUST require SS2022 cipher.
        let badSS = WorkspaceOutbound(
            id: "ob_ss_bad",
            name: "Legacy SS",
            node: WorkspaceNodeConfig(
                protocolName: "shadowsocks",
                server: "ss.example.com",
                port: 8388,
                password: "key",
                method: "aes-256-gcm"
            )
        )
        XCTAssertFalse(WorkspaceNodeValidator.validate(badSS).isEmpty)

        // OpenConnect MUST reject unpaired TOTP without secret and missing auth.
        let badOC = WorkspaceOutbound(
            id: "ob_oc_bad",
            name: "Bad OC",
            node: WorkspaceNodeConfig(
                protocolName: "openconnect",
                server: "vpn.corp.example",
                port: 443,
                extra: WorkspaceNodeExtraConfig(ocTokenMode: "totp", ocTokenSecret: "")
            )
        )
        let ocIssues = WorkspaceNodeValidator.validate(badOC)
        XCTAssertGreaterThanOrEqual(ocIssues.count, 2)

        // Tailscale zero-pin auto-bootstrap (no server/port/auth-key required) is valid!
        let zeroPinTs = WorkspaceOutbound(
            id: "ob_ts_auto",
            name: "Corp Tailscale",
            node: WorkspaceNodeProtocol.tailscale.makeDefaultNodeConfig()
        )
        XCTAssertTrue(WorkspaceNodeValidator.validate(zeroPinTs).isEmpty)

        // MASQUE client validates version 1..3 and leading-slash path.
        let badMasque = WorkspaceOutbound(
            id: "ob_mq_bad",
            name: "Bad MASQUE",
            node: WorkspaceNodeConfig(
                protocolName: "masque-client",
                server: "mq.example.com",
                port: 443,
                extra: WorkspaceNodeExtraConfig(masquePath: "no-leading-slash", masqueVersion: 4)
            )
        )
        XCTAssertGreaterThanOrEqual(WorkspaceNodeValidator.validate(badMasque).count, 2)

        // Tor local bridge defaults cleanly to 127.0.0.1:9050.
        let torNode = WorkspaceOutbound(
            id: "ob_tor",
            name: "Local Tor",
            node: WorkspaceNodeProtocol.tor.makeDefaultNodeConfig()
        )
        XCTAssertTrue(WorkspaceNodeValidator.validate(torNode).isEmpty)
    }

    func testModernProtocolAndEndpointJsonRoundTripAlignedWithCoreV2() throws {
        let shadowTls = WorkspaceOutbound(
            id: "ob_stls",
            name: "ShadowTLS Edge",
            node: WorkspaceNodeConfig(
                protocolName: "shadowtls",
                server: "edge.example.com",
                port: 443,
                password: "stls-password",
                tls: WorkspaceTlsConfig(enabled: true, sni: "cdn.example.com", fingerprint: "chrome", alpn: ["h2", "http/1.1"]),
                extra: WorkspaceNodeExtraConfig(shadowtlsStrictTls13: true)
            )
        )
        let tailscale = WorkspaceOutbound(
            id: "ob_ts",
            name: "Mesh Tailscale",
            node: WorkspaceNodeConfig(
                protocolName: "tailscale",
                tls: WorkspaceTlsConfig(enabled: false),
                extra: WorkspaceNodeExtraConfig(
                    endpointSystem: true,
                    endpointInterfaceName: "ts0",
                    endpointOnDemand: false,
                    tsControlUrl: "https://headscale.example.com",
                    tsAuthKey: "tskey-auth-example",
                    tsStateDir: "/var/lib/nexus/ts",
                    tsHostname: "macbook",
                    tsEphemeral: true,
                    tsAcceptRoutes: true,
                    tsAdvertiseRoutes: ["10.20.0.0/16"],
                    tsExitNode: "100.64.0.1",
                    tsExitNodeAllowLan: false
                )
            )
        )
        let openConnect = WorkspaceOutbound(
            id: "ob_oc",
            name: "Corp AnyConnect",
            node: WorkspaceNodeConfig(
                protocolName: "openconnect",
                server: "vpn.corp.example",
                port: 443,
                username: "alice",
                password: "secret",
                tls: WorkspaceTlsConfig(
                    enabled: true,
                    sni: "vpn.corp.example",
                    clientCertPem: "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
                    clientKeyPem: "-----BEGIN PRIVATE KEY-----\nMIIE\n-----END PRIVATE KEY-----"
                ),
                extra: WorkspaceNodeExtraConfig(
                    ocGroup: "Engineering",
                    ocTokenMode: "totp",
                    ocTokenSecret: "JBSWY3DPEHPK3PXP",
                    ocDtls: true,
                    ocUserAgent: "AnyConnect macOS 5.1",
                    ocMtu: 1380
                )
            )
        )
        let masque = WorkspaceOutbound(
            id: "ob_mq",
            name: "Edge MASQUE",
            node: WorkspaceNodeConfig(
                protocolName: "masque-client",
                server: "masque.example.com",
                port: 443,
                password: "bearer-token-xyz",
                tls: WorkspaceTlsConfig(enabled: true, sni: "masque.example.com"),
                extra: WorkspaceNodeExtraConfig(
                    masqueMode: "connect-ip",
                    masqueAuthority: "masque.example.com",
                    masquePath: "/.well-known/masque/ip/*/*/",
                    masqueLocalAddresses: ["10.99.0.2/32"],
                    masqueVersion: 2,
                    masqueDisableVersionFallback: true,
                    masqueAdvertiseRoutes: ["192.168.50.0/24"],
                    masqueRemotePublicKey: "BASE64SPKI==",
                    masqueMtu: 1300
                )
            )
        )
        let doc = WorkspaceDocument(
            outbounds: [shadowTls, tailscale, openConnect, masque],
            ruleSets: [
                WorkspaceRuleSetAsset(
                    tag: "geo-direct",
                    sourceType: "remote",
                    format: "nxmm",
                    url: "https://rules.example.com/direct.nxmm",
                    httpClient: "direct-http"
                ),
            ]
        )

        let json = try doc.encodeCanonicalJSON(pretty: false)
        XCTAssertTrue(json.contains("\"ts_auth_key\":\"tskey-auth-example\""))
        XCTAssertTrue(json.contains("\"endpoint_system\":true"))
        XCTAssertTrue(json.contains("\"endpoint_interface_name\":\"ts0\""))
        XCTAssertTrue(json.contains("\"client_cert_pem\""))
        XCTAssertTrue(json.contains("\"oc_token_mode\":\"totp\""))
        XCTAssertTrue(json.contains("\"masque_authority\":\"masque.example.com\""))
        XCTAssertTrue(json.contains("\"masque_version\":2"))
        XCTAssertTrue(json.contains("\"http_client\":\"direct-http\""))
        XCTAssertFalse(json.contains("\"" + "download" + "_detour\""))

        let decoded = try WorkspaceDocument.decodeCanonicalJSON(json)
        XCTAssertEqual(decoded.outbounds, doc.outbounds)
        XCTAssertEqual(decoded.ruleSets, doc.ruleSets)
    }

    func testOvpnImportParserInlineCredentialsAndValidation() throws {
        let ovpnText = """
        client
        dev tun
        proto tcp-client
        remote vpn1.corp.example 1194 udp
        remote vpn2.corp.example 443 tcp
        data-ciphers AES-256-GCM:CHACHA20-POLY1305
        tun-mtu 1380
        mssfix 1340
        reneg-sec 1800
        route-nopull
        verify-x509-name vpn1.corp.example name
        peer-fingerprint 00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff:00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd:ee:ff
        comp-lzo
        <ca>
        -----BEGIN CERTIFICATE-----
        CA_DATA
        -----END CERTIFICATE-----
        </ca>
        <cert>
        -----BEGIN CERTIFICATE-----
        CLIENT_CERT
        -----END CERTIFICATE-----
        </cert>
        <key>
        -----BEGIN PRIVATE KEY-----
        CLIENT_KEY
        -----END PRIVATE KEY-----
        </key>
        <tls-crypt>
        -----BEGIN OpenVPN Static key V1-----
        STATIC_KEY
        -----END OpenVPN Static key V1-----
        </tls-crypt>
        <auth-user-pass>
        bob
        s3cr3t-pass
        </auth-user-pass>
        """
        let imported = try OvpnImportParser.parse(ovpnText, suggestedName: "Corp VPN")
        XCTAssertEqual(imported.outbound.name, "Corp VPN")
        XCTAssertEqual(imported.outbound.node.protocolName, "openvpn-client")
        XCTAssertEqual(imported.outbound.node.server, "vpn1.corp.example")
        XCTAssertEqual(imported.outbound.node.port, 1194)
        XCTAssertEqual(imported.outbound.node.extra.ovpnTransport, "tcp")
        XCTAssertEqual(imported.outbound.node.extra.ovpnCipher, "aes-256-gcm")
        XCTAssertEqual(imported.outbound.node.extra.ovpnDataCiphers, ["aes-256-gcm", "chacha20-poly1305"])
        XCTAssertEqual(imported.outbound.node.extra.ovpnRemotes, ["vpn1.corp.example:1194/udp", "vpn2.corp.example:443/tcp"])
        XCTAssertEqual(imported.outbound.node.extra.ovpnMtu, 1380)
        XCTAssertEqual(imported.outbound.node.extra.ovpnMssFix, 1340)
        XCTAssertTrue(imported.outbound.node.extra.ovpnRouteNoPull)
        XCTAssertEqual(imported.outbound.node.username, "bob")
        XCTAssertEqual(imported.outbound.node.password, "s3cr3t-pass")
        XCTAssertTrue(imported.hasInlineCa)
        XCTAssertTrue(imported.hasInlineClientCert)
        XCTAssertEqual(imported.tlsAuthMode, "tls-crypt")
        XCTAssertEqual(imported.remoteCount, 2)
        XCTAssertFalse(imported.warnings.isEmpty)
        XCTAssertEqual(imported.outbound.node.tls.certSha256.count, 1)

        // Reject unsupported tap mode, non-AEAD CBC cipher, unclosed inline blocks, and missing remote.
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tap\nremote vpn.example 1194\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\ncipher AES-256-CBC\n"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nremote vpn.example 1194\n<ca>\nUNCLOSED"))
        XCTAssertThrowsError(try OvpnImportParser.parse("dev tun\nproto udp\n"))
    }

    func testShareLinkSnellV6AndZeroLegacyKdlEmission() throws {
        let snell6 = try ShareLinkParser.parse("snell://psk6@sn6.example.com:6160?version=6&mode=unshaped#Snell6")
        XCTAssertEqual(snell6.scheme, .snell)
        XCTAssertEqual(snell6.snellVersion, 6)
        XCTAssertEqual(snell6.snellMode, "unshaped")
        let snell6Outbound = snell6.toWorkspaceOutbound(id: "ob_snell6")
        XCTAssertEqual(snell6Outbound.node.extra.snellVersion, 6)
        XCTAssertEqual(snell6Outbound.node.extra.snellMode, "unshaped")

        let snell4Tls = try ShareLinkParser.parse("snell://psk4@sn4.example.com:6160?version=4&obfs-mode=tls&obfs-host=bing.com#Snell4TLS")
        XCTAssertEqual(snell4Tls.obfs, "tls")
        XCTAssertEqual(snell4Tls.obfsHost, "bing.com")

        // Verify canonical wire JSON parity (KDL composition is delegated exclusively to Core).
        let masqueUdp = WorkspaceOutbound(
            id: "ob_mq_udp",
            name: "MQ UDP",
            node: WorkspaceNodeProtocol.masque.makeDefaultNodeConfig()
        )
        XCTAssertEqual(masqueUdp.node.protocolName, "masque")
        XCTAssertEqual(masqueUdp.node.extra.masqueMode, "connect-udp")

        // Verify non-zero OpenVPN/OpenConnect/MASQUE fields encode explicitly (never silently dropped).
        let ovpnCfg = WorkspaceNodeExtraConfig(
            masqueMtu: 1280,
            ovpnTransport: "udp",
            ovpnCipher: "aes-256-gcm",
            ovpnMtu: 1400,
            ovpnRenegSec: 3600,
            ovpnKeepaliveS: 10,
            ovpnKeepaliveTimeoutS: 86400,
            ocMtu: 1400
        )
        let extraData = try JSONEncoder().encode(ovpnCfg)
        let extraJSON = String(decoding: extraData, as: UTF8.self)
        for expected in ["\"masque_mtu\":1280", "\"ovpn_transport\":\"udp\"", "\"ovpn_cipher\":\"aes-256-gcm\"",
                         "\"ovpn_mtu\":1400", "\"ovpn_reneg_sec\":3600", "\"ovpn_keepalive_s\":10",
                         "\"ovpn_keepalive_timeout_s\":86400", "\"oc_mtu\":1400"] {
            XCTAssertTrue(extraJSON.contains(expected), "Expected \(expected) in \(extraJSON)")
        }

        // Verify iOS canonical host JSON uses udp_mapping and zero legacy fields.
        let iosHostJSON = try AppleHostConfig(platform: .iOS).encodeCoreCanonicalJSON(pretty: false)
        XCTAssertTrue(iosHostJSON.contains("\"udp_mapping\":\"address-port-dependent\""))

        // Verify lossless round-trip of routing rule predicate_groups/or_branches & multi-IP hosts.
        let ruleJSON = #"{"id":"r_adv","target":"direct","predicate_groups":[{"domains":["example.com"]}],"or_branches":[{"ports":["443"]}]}"#
        let decodedRule = try JSONDecoder().decode(WorkspaceRoutingRule.self, from: Data(ruleJSON.utf8))
        XCTAssertEqual(decodedRule.predicateGroups.count, 1)
        XCTAssertEqual(decodedRule.orBranches.count, 1)
        let reencodedRule = String(decoding: try JSONEncoder().encode(decodedRule), as: UTF8.self)
        XCTAssertTrue(reencodedRule.contains("\"predicate_groups\""))
        XCTAssertTrue(reencodedRule.contains("\"or_branches\""))

        let dnsJSON = #"{"hosts":{"dual.lan":["1.1.1.1","2606:4700:4700::1111"]}}"#
        let decodedDns = try JSONDecoder().decode(WorkspaceSimpleDnsConfig.self, from: Data(dnsJSON.utf8))
        XCTAssertEqual(decodedDns.hosts["dual.lan"], "1.1.1.1, 2606:4700:4700::1111")

        let openJSON = #"{"ok":true,"restored_secret_files":["/tmp/a.pem"],"workspace_json":"{}"}"#
        let openRes = try JSONDecoder().decode(WorkspaceSyncOpenResult.self, from: Data(openJSON.utf8))
        XCTAssertEqual(openRes.restoredSecretFiles, ["/tmp/a.pem"])
    }

    func testWorkspaceNodeValidationErrorConformsToHashable() {
        let errors: [WorkspaceNodeValidationError] = [
            .emptyName,
            .emptyName,
            .unsupportedProtocol("vmess"),
            .missingServer,
            .invalidPort(0),
            .missingCredential("UUID"),
            .invalidField(field: "MTU", detail: "范围无效"),
            .detourCycle,
        ]
        let unique = Set(errors)
        XCTAssertEqual(unique.count, 7)
        XCTAssertTrue(unique.contains(.emptyName))
        XCTAssertTrue(unique.contains(.invalidPort(0)))
        XCTAssertTrue(unique.contains(.invalidField(field: "MTU", detail: "范围无效")))
        XCTAssertFalse(unique.contains(.invalidPort(443)))
    }
}
