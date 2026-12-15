#if canImport(SwiftUI)
import Foundation
import NexusCoreBridge

/// Editable form state backing `NodeEndpointEditorSheet` for both manual proxy nodes and L3 endpoints.
/// Masks existing `keychain://` references on load so raw vault refs are never displayed in plain text fields
/// and preserves untouched refs cleanly on save.
internal struct NodeEndpointDraft: Sendable, Equatable {
    var stableId: String
    var existingId: String?
    var existingTag: String
    var existingSubscriptionId: String
    var existingPinned: Bool
    var existingSortOrder: Int

    var category: WorkspaceNodeCategory
    var proto: WorkspaceNodeProtocol
    var name: String
    var server: String
    var portText: String
    var username: String
    var password: String
    var method: String
    var flow: String
    var encryption: String
    var packetEncoding: String
    var detourTarget: String
    var tls: WorkspaceTlsConfig
    var transport: WorkspaceTransportConfig
    var multiplex: WorkspaceMultiplexConfig
    var extra: WorkspaceNodeExtraConfig

    // Comma-separated string helpers for clean cross-platform form editing
    var certPinsText: String
    var sshHostKeysText: String
    var alpnText: String
    var wgLocalAddressesText: String
    var masqueLocalAddressesText: String
    var masqueAdvertiseRoutesText: String
    var tsAdvertiseRoutesText: String
    var mtuText: String
    var preservedVaultRefs: [String: String] = [:]

    init(editing outbound: WorkspaceOutbound? = nil, initialCategory: WorkspaceNodeCategory = .proxy) {
        if let ob = outbound {
            let resolvedProto = WorkspaceNodeProtocol.fromWire(ob.node.protocolName) ?? .vless
            var vaultRefs: [String: String] = [:]
            self.stableId = ob.id
            self.existingId = ob.id
            self.existingTag = ob.tag
            self.existingSubscriptionId = ob.subscriptionId
            self.existingPinned = ob.pinned
            self.existingSortOrder = ob.sortOrder
            self.category = resolvedProto.category
            self.proto = resolvedProto
            self.name = ob.name
            self.server = ob.node.server
            self.portText = ob.node.port > 0 ? String(ob.node.port) : String(resolvedProto.defaultPort)
            if resolvedProto == .vless {
                let rawUuid = !ob.node.password.isEmpty ? ob.node.password : ob.node.username
                let uuidKey = !ob.node.password.isEmpty ? "password" : "username"
                self.username = ""
                self.password = Self.maskVaultRef(rawUuid, key: uuidKey, into: &vaultRefs)
            } else {
                self.username = resolvedProto == .tuic
                    ? Self.maskVaultRef(ob.node.username, key: "username", into: &vaultRefs)
                    : ob.node.username
                self.password = Self.maskVaultRef(ob.node.password, key: "password", into: &vaultRefs)
            }
            self.method = ob.node.method
            self.flow = ob.node.flow
            self.encryption = ob.node.encryption
            self.packetEncoding = (resolvedProto == .shadowsocks && ob.node.packetEncoding.lowercased() == "v2")
                ? "uot"
                : ob.node.packetEncoding
            self.detourTarget = resolvedProto == .tailscale ? "" : ob.detourTarget
            var maskedTls = ob.node.tls
            maskedTls.clientKeyPem = Self.maskVaultRef(maskedTls.clientKeyPem, key: "tls.client_key_pem", into: &vaultRefs)
            self.tls = maskedTls
            self.transport = ob.node.transport
            self.multiplex = ob.node.multiplex
            var normExtra = ob.node.extra
            Self.maskVaultedExtraFields(&normExtra, into: &vaultRefs)
            if normExtra.snellMode.isEmpty { normExtra.snellMode = "default" }
            if normExtra.tuicCongestionControl.isEmpty { normExtra.tuicCongestionControl = "bbr" }
            if normExtra.naiveProtocol.isEmpty { normExtra.naiveProtocol = "h2" }
            if resolvedProto == .openvpnClient {
                if normExtra.ovpnTransport.isEmpty { normExtra.ovpnTransport = "udp" }
                if normExtra.ovpnCipher.isEmpty { normExtra.ovpnCipher = "aes-256-gcm" }
            }
            if normExtra.ovpnTlsAuthMode == "none" { normExtra.ovpnTlsAuthMode = "" }
            if normExtra.ocTokenMode == "none" { normExtra.ocTokenMode = "" }
            if (resolvedProto == .openvpnClient || resolvedProto == .openconnect) && normExtra.endpointSystem {
                normExtra.endpointOnDemand = false
            }
            self.extra = normExtra
            self.preservedVaultRefs = vaultRefs
            self.certPinsText = ob.node.tls.certSha256.joined(separator: ", ")
            self.sshHostKeysText = ob.node.extra.sshHostKeySha256.joined(separator: ", ")
            self.alpnText = ob.node.tls.alpn.joined(separator: ", ")
            self.wgLocalAddressesText = ob.node.extra.wgLocalAddresses.joined(separator: ", ")
            self.masqueLocalAddressesText = ob.node.extra.masqueLocalAddresses.joined(separator: ", ")
            self.masqueAdvertiseRoutesText = ob.node.extra.masqueAdvertiseRoutes.joined(separator: ", ")
            self.tsAdvertiseRoutesText = ob.node.extra.tsAdvertiseRoutes.joined(separator: ", ")
            self.mtuText = Self.initialMtuText(for: resolvedProto, extra: ob.node.extra)
        } else {
            let defaultProto: WorkspaceNodeProtocol = initialCategory == .l3Endpoint ? .wireguard : .vless
            let defaults = defaultProto.makeDefaultNodeConfig()
            self.stableId = WorkspaceStore.newOutboundID()
            self.existingId = nil
            self.existingTag = ""
            self.existingSubscriptionId = ""
            self.existingPinned = false
            self.existingSortOrder = 0
            self.category = initialCategory
            self.proto = defaultProto
            self.name = ""
            self.server = defaults.server
            self.portText = String(defaults.port)
            self.username = ""
            self.password = ""
            self.method = defaults.method
            self.flow = ""
            self.encryption = ""
            self.packetEncoding = ""
            self.detourTarget = ""
            self.tls = defaults.tls
            self.transport = defaults.transport
            self.multiplex = defaults.multiplex
            var normExtra = defaults.extra
            if normExtra.snellMode.isEmpty { normExtra.snellMode = "default" }
            if normExtra.tuicCongestionControl.isEmpty { normExtra.tuicCongestionControl = "bbr" }
            if normExtra.naiveProtocol.isEmpty { normExtra.naiveProtocol = "h2" }
            if normExtra.ovpnTlsAuthMode == "none" { normExtra.ovpnTlsAuthMode = "" }
            if normExtra.ocTokenMode == "none" { normExtra.ocTokenMode = "" }
            self.extra = normExtra
            self.certPinsText = ""
            self.sshHostKeysText = ""
            self.alpnText = ""
            self.wgLocalAddressesText = defaults.extra.wgLocalAddresses.joined(separator: ", ")
            self.masqueLocalAddressesText = ""
            self.masqueAdvertiseRoutesText = ""
            self.tsAdvertiseRoutesText = ""
            self.mtuText = Self.initialMtuText(for: defaultProto, extra: defaults.extra)
        }
    }

    mutating func switchProtocol(to nextProto: WorkspaceNodeProtocol) {
        let prevDefaultPort = String(proto.defaultPort)
        let prevWasTorDefault = proto == .tor && server == "127.0.0.1"
        proto = nextProto
        category = nextProto.category
        let defaults = nextProto.makeDefaultNodeConfig()
        if portText.trimmingCharacters(in: .whitespaces).isEmpty || portText == prevDefaultPort {
            portText = String(nextProto.defaultPort)
        }
        if nextProto == .tor && server.trimmingCharacters(in: .whitespaces).isEmpty {
            server = "127.0.0.1"
        } else if prevWasTorDefault && nextProto != .tor {
            server = ""
        }
        if nextProto == .shadowsocks && !WorkspaceNodeProtocol.supportedSs2022Methods.contains(method) {
            method = defaults.method
        }
        if nextProto == .snell && extra.snellVersion != 4 && extra.snellVersion != 6 {
            extra.snellVersion = 6
        }
        if extra.snellMode.isEmpty { extra.snellMode = "default" }
        if extra.tuicCongestionControl.isEmpty { extra.tuicCongestionControl = "bbr" }
        if extra.naiveProtocol.isEmpty { extra.naiveProtocol = "h2" }
        if extra.ovpnTlsAuthMode == "none" { extra.ovpnTlsAuthMode = "" }
        if extra.ocTokenMode == "none" { extra.ocTokenMode = "" }
        if nextProto == .wireguard && wgLocalAddressesText.trimmingCharacters(in: .whitespaces).isEmpty {
            wgLocalAddressesText = defaults.extra.wgLocalAddresses.joined(separator: ", ")
        }
        if nextProto == .masque && extra.masquePath.isEmpty {
            extra.masquePath = defaults.extra.masquePath
        }
        if nextProto == .masqueClient && extra.masquePath.isEmpty {
            extra.masquePath = defaults.extra.masquePath
        }
        if nextProto == .openvpnClient {
            if extra.ovpnTransport.isEmpty { extra.ovpnTransport = defaults.extra.ovpnTransport }
            if extra.ovpnCipher.isEmpty { extra.ovpnCipher = defaults.extra.ovpnCipher }
        }
        if nextProto == .tailscale {
            detourTarget = ""
            if extra.tsControlUrl.isEmpty { extra.tsControlUrl = defaults.extra.tsControlUrl }
        }
        if (nextProto == .openvpnClient || nextProto == .openconnect) && extra.endpointSystem {
            extra.endpointOnDemand = false
        }
        tls.enabled = defaults.tls.enabled
        mtuText = Self.initialMtuText(for: nextProto, extra: extra)
    }

    func buildOutbound() -> WorkspaceOutbound {
        var nextTls = tls
        nextTls.certSha256 = Self.splitCSV(certPinsText)
        nextTls.alpn = Self.splitCSV(alpnText)
        nextTls.clientKeyPem = restoreVaulted(nextTls.clientKeyPem, key: "tls.client_key_pem")

        var nextExtra = extra
        restoreVaultedExtraFields(&nextExtra)
        nextExtra.sshHostKeySha256 = Self.splitCSV(sshHostKeysText)
        nextExtra.wgLocalAddresses = Self.splitCSV(wgLocalAddressesText)
        nextExtra.masqueLocalAddresses = Self.splitCSV(masqueLocalAddressesText)
        nextExtra.masqueAdvertiseRoutes = Self.splitCSV(masqueAdvertiseRoutesText)
        nextExtra.tsAdvertiseRoutes = Self.splitCSV(tsAdvertiseRoutesText)
        if let parsedMtu = Int(mtuText.trimmingCharacters(in: .whitespacesAndNewlines)), parsedMtu > 0 {
            switch proto {
            case .wireguard: nextExtra.wgMtu = parsedMtu
            case .openvpnClient: nextExtra.ovpnMtu = parsedMtu
            case .openconnect: nextExtra.ocMtu = parsedMtu
            case .masqueClient: nextExtra.masqueMtu = parsedMtu
            default: break
            }
        }
        let trimmedServer = server.trimmingCharacters(in: .whitespacesAndNewlines)
        let port = Int(portText.trimmingCharacters(in: .whitespacesAndNewlines)) ?? 0
        if proto == .masque && nextExtra.masqueMode.isEmpty {
            nextExtra.masqueMode = "connect-udp"
        }
        if proto == .masqueClient && nextExtra.masqueMode.isEmpty {
            nextExtra.masqueMode = "connect-ip"
        }
        if proto == .openvpnClient {
            let effTr = nextExtra.ovpnTransport.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if nextExtra.ovpnRemotes.count == 1 && !trimmedServer.isEmpty && port > 0 {
                let hostFmt = trimmedServer.contains(":") && !trimmedServer.hasPrefix("[")
                    ? "[\(trimmedServer)]"
                    : trimmedServer
                nextExtra.ovpnRemotes = ["\(hostFmt):\(port)/\(effTr == "tcp" ? "tcp" : "udp")"]
            }
            let effCipher = nextExtra.ovpnCipher.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !effCipher.isEmpty && !nextExtra.ovpnDataCiphers.isEmpty,
               nextExtra.ovpnDataCiphers.first?.lowercased() != effCipher {
                nextExtra.ovpnDataCiphers = [effCipher] + nextExtra.ovpnDataCiphers.filter { $0.lowercased() != effCipher }
            }
        }
        if (proto == .openvpnClient || proto == .openconnect) && nextExtra.endpointSystem {
            nextExtra.endpointOnDemand = false
        }

        let resolvedUsername: String
        let resolvedPassword: String
        if proto == .vless {
            let trimmedUuid = password.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedUuid.isEmpty {
                resolvedPassword = trimmedUuid
                resolvedUsername = ""
            } else if let ref = preservedVaultRefs["password"] {
                resolvedPassword = ref
                resolvedUsername = ""
            } else if let ref = preservedVaultRefs["username"] {
                resolvedPassword = ""
                resolvedUsername = ref
            } else {
                resolvedPassword = ""
                resolvedUsername = ""
            }
        } else {
            let trimmedUser = username.trimmingCharacters(in: .whitespacesAndNewlines)
            resolvedUsername = proto == .tuic ? restoreVaulted(trimmedUser, key: "username") : trimmedUser
            resolvedPassword = restoreVaulted(password, key: "password")
        }

        let node = WorkspaceNodeConfig(
            protocolName: proto.rawValue,
            server: trimmedServer,
            port: port,
            username: resolvedUsername,
            password: resolvedPassword,
            method: method.trimmingCharacters(in: .whitespacesAndNewlines),
            flow: flow.trimmingCharacters(in: .whitespacesAndNewlines),
            encryption: encryption.trimmingCharacters(in: .whitespacesAndNewlines),
            packetEncoding: packetEncoding.trimmingCharacters(in: .whitespacesAndNewlines),
            tls: nextTls,
            transport: transport,
            multiplex: multiplex,
            extra: nextExtra
        )
        return WorkspaceOutbound(
            id: existingId ?? stableId,
            tag: existingTag,
            name: name.trimmingCharacters(in: .whitespacesAndNewlines),
            subscriptionId: existingSubscriptionId,
            kind: .protocol,
            node: node,
            detourTarget: proto == .tailscale ? "" : detourTarget,
            detourBroken: false,
            pinned: existingPinned,
            sortOrder: existingSortOrder
        )
    }

    func secretLabel(_ base: String, keys: [String]) -> String {
        keys.contains(where: { preservedVaultRefs[$0] != nil }) ? "\(base)（已保存，留空保持）" : base
    }

    private static func maskVaultRef(_ value: String, key: String, into refs: inout [String: String]) -> String {
        guard WorkspaceSecretVault.hasAnyKeychainScheme(value) else { return value }
        refs[key] = value
        return ""
    }

    private static func maskVaultedExtraFields(_ extra: inout WorkspaceNodeExtraConfig, into refs: inout [String: String]) {
        extra.ovpnStaticKeyPem = maskVaultRef(extra.ovpnStaticKeyPem, key: "extra.ovpn_static_key_pem", into: &refs)
        extra.wgPresharedKey = maskVaultRef(extra.wgPresharedKey, key: "extra.wg_preshared_key", into: &refs)
        extra.tsAuthKey = maskVaultRef(extra.tsAuthKey, key: "extra.ts_auth_key", into: &refs)
        extra.ocCookie = maskVaultRef(extra.ocCookie, key: "extra.oc_cookie", into: &refs)
        extra.ocTokenSecret = maskVaultRef(extra.ocTokenSecret, key: "extra.oc_token_secret", into: &refs)
        extra.snellUserKey = maskVaultRef(extra.snellUserKey, key: "extra.snell_userkey", into: &refs)
        extra.hy2SalamanderPassword = maskVaultRef(extra.hy2SalamanderPassword, key: "extra.hy2_salamander_password", into: &refs)
        extra.sshPrivateKeyPassphrase = maskVaultRef(extra.sshPrivateKeyPassphrase, key: "extra.ssh_private_key_passphrase", into: &refs)
        let fmType = extra.finalmaskType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if fmType == "salamander" || WorkspaceSecretVault.hasAnyKeychainScheme(extra.finalmaskParam) {
            extra.finalmaskParam = maskVaultRef(extra.finalmaskParam, key: "extra.finalmask_param", into: &refs)
        }
    }

    private func restoreVaulted(_ edited: String, key: String) -> String {
        edited.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? (preservedVaultRefs[key] ?? "") : edited
    }

    private func restoreVaultedExtraFields(_ extra: inout WorkspaceNodeExtraConfig) {
        extra.ovpnStaticKeyPem = restoreVaulted(extra.ovpnStaticKeyPem, key: "extra.ovpn_static_key_pem")
        extra.wgPresharedKey = restoreVaulted(extra.wgPresharedKey, key: "extra.wg_preshared_key")
        extra.tsAuthKey = restoreVaulted(extra.tsAuthKey, key: "extra.ts_auth_key")
        extra.ocCookie = restoreVaulted(extra.ocCookie, key: "extra.oc_cookie")
        extra.ocTokenSecret = restoreVaulted(extra.ocTokenSecret, key: "extra.oc_token_secret")
        extra.snellUserKey = restoreVaulted(extra.snellUserKey, key: "extra.snell_userkey")
        extra.hy2SalamanderPassword = restoreVaulted(extra.hy2SalamanderPassword, key: "extra.hy2_salamander_password")
        extra.sshPrivateKeyPassphrase = restoreVaulted(extra.sshPrivateKeyPassphrase, key: "extra.ssh_private_key_passphrase")
        if extra.finalmaskType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "salamander" {
            extra.finalmaskParam = restoreVaulted(extra.finalmaskParam, key: "extra.finalmask_param")
        }
    }

    private static func splitCSV(_ raw: String) -> [String] {
        raw.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    private static func initialMtuText(for proto: WorkspaceNodeProtocol, extra: WorkspaceNodeExtraConfig) -> String {
        switch proto {
        case .wireguard: return String(extra.wgMtu > 0 ? extra.wgMtu : 1420)
        case .openvpnClient: return String(extra.ovpnMtu > 0 ? extra.ovpnMtu : 1400)
        case .openconnect: return String(extra.ocMtu > 0 ? extra.ocMtu : 1400)
        case .masqueClient: return String(extra.masqueMtu > 0 ? extra.masqueMtu : 1280)
        default: return "1420"
        }
    }
}
#endif
