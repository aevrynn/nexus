import Foundation

/// High-level node category distinguishing ordinary L4/L7 proxy outbounds from L3 endpoints.
public enum WorkspaceNodeCategory: String, Codable, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    case proxy = "proxy"
    case l3Endpoint = "l3_endpoint"

    public var id: String { rawValue }

    public var displayTitle: String {
        switch self {
        case .proxy: return "代理协议"
        case .l3Endpoint: return "网络协议"
        }
    }
}

/// Canonical manual proxy protocols (`outbounds {}`) and L3 endpoints (`endpoints {}`) supported by Nexus Core.
public enum WorkspaceNodeProtocol: String, Codable, Sendable, Equatable, Hashable, CaseIterable, Identifiable {
    // Ordinary Proxy Nodes (`outbounds {}`)
    case vless = "vless"
    case trojan = "trojan"
    case anytls = "anytls"
    case shadowsocks = "shadowsocks"
    case hysteria2 = "hysteria2"
    case tuic = "tuic"
    case naive = "naive"
    case snell = "snell"
    case shadowtls = "shadowtls"
    case ssh = "ssh"
    case socks5 = "socks5"
    case http = "http-connect"
    case masque = "masque"
    case tor = "tor"
    // L3 Endpoints (`endpoints {}`)
    case wireguard = "wireguard"
    case tailscale = "tailscale"
    case openvpnClient = "openvpn-client"
    case openconnect = "openconnect"
    case masqueClient = "masque-client"

    public var id: String { rawValue }

    public static let proxyProtocols: [WorkspaceNodeProtocol] = [
        .vless, .trojan, .anytls, .shadowsocks, .hysteria2, .tuic,
        .naive, .snell, .shadowtls, .ssh, .socks5, .http, .masque, .tor,
    ]

    public static let l3EndpointProtocols: [WorkspaceNodeProtocol] = [
        .wireguard, .tailscale, .openvpnClient, .openconnect, .masqueClient,
    ]

    public static let supportedSs2022Methods: [String] = [
        "2022-blake3-aes-128-gcm",
        "2022-blake3-aes-256-gcm",
        "2022-blake3-chacha20-poly1305",
    ]

    public static let removedLegacyProtocols: Set<String> = [
        "vmess", "ssr", "shadowsocksr", "hysteria", "block", "dns",
    ]

    public var category: WorkspaceNodeCategory {
        isL3Endpoint ? .l3Endpoint : .proxy
    }

    public func supportsOnDemand(system: Bool) -> Bool {
        self == .wireguard || (self == .masqueClient && !system)
    }

    public var isL3Endpoint: Bool {
        switch self {
        case .wireguard, .tailscale, .openvpnClient, .openconnect, .masqueClient:
            return true
        default:
            return false
        }
    }

    public var displayTitle: String {
        switch self {
        case .vless: return "VLESS"
        case .trojan: return "Trojan"
        case .anytls: return "AnyTLS"
        case .shadowsocks: return "Shadowsocks 2022"
        case .hysteria2: return "Hysteria2"
        case .tuic: return "TUIC v5"
        case .naive: return "NaiveProxy"
        case .snell: return "Snell"
        case .shadowtls: return "ShadowTLS v3"
        case .ssh: return "SSH"
        case .socks5: return "SOCKS5"
        case .http: return "HTTP / HTTPS"
        case .masque: return "MASQUE (UDP)"
        case .tor: return "Tor"
        case .wireguard: return "WireGuard"
        case .tailscale: return "Tailscale"
        case .openvpnClient: return "OpenVPN"
        case .openconnect: return "OpenConnect"
        case .masqueClient: return "MASQUE (IP)"
        }
    }

    public var defaultPort: Int {
        switch self {
        case .vless, .trojan, .anytls, .hysteria2, .tuic, .naive, .shadowtls, .http, .masque, .openconnect, .masqueClient:
            return 443
        case .shadowsocks: return 8388
        case .snell: return 6160
        case .ssh: return 22
        case .socks5: return 1080
        case .tor: return 9050
        case .wireguard: return 51820
        case .tailscale: return 443
        case .openvpnClient: return 1194
        }
    }

    public var requiresServerEndpoint: Bool {
        self != .tailscale && self != .tor
    }

    public var supportsTls: Bool {
        switch self {
        case .vless, .trojan, .anytls, .hysteria2, .tuic, .naive, .shadowtls,
             .http, .masque, .openvpnClient, .openconnect, .masqueClient:
            return true
        default:
            return false
        }
    }

    public var supportsTransport: Bool {
        switch self {
        case .vless, .trojan, .anytls:
            return true
        default:
            return false
        }
    }

    public var supportsMultiplex: Bool {
        switch self {
        case .vless, .trojan, .shadowsocks, .snell:
            return true
        default:
            return false
        }
    }

    public static func fromWire(_ raw: String) -> WorkspaceNodeProtocol? {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "vless": return .vless
        case "trojan": return .trojan
        case "anytls": return .anytls
        case "shadowsocks", "ss": return .shadowsocks
        case "hysteria2", "hy2": return .hysteria2
        case "tuic": return .tuic
        case "naive": return .naive
        case "snell": return .snell
        case "shadowtls": return .shadowtls
        case "ssh": return .ssh
        case "socks5", "socks": return .socks5
        case "http", "https", "http-connect": return .http
        case "tor": return .tor
        case "wireguard", "wg": return .wireguard
        case "tailscale": return .tailscale
        case "openvpn-client", "openvpn": return .openvpnClient
        case "openconnect": return .openconnect
        case "masque": return .masque
        case "masque-client": return .masqueClient
        default: return nil
        }
    }

    /// Creates a clean default `WorkspaceNodeConfig` tailored to this protocol or L3 endpoint.
    public func makeDefaultNodeConfig() -> WorkspaceNodeConfig {
        var extra = WorkspaceNodeExtraConfig()
        var tls = WorkspaceTlsConfig(enabled: supportsTls)
        var server = ""
        var method = ""
        switch self {
        case .shadowsocks:
            method = Self.supportedSs2022Methods[0]
            tls.enabled = false
        case .snell:
            extra.snellVersion = 6
            extra.snellMode = "default"
            tls.enabled = false
        case .naive:
            extra.naiveProtocol = "h2"
        case .tuic:
            extra.tuicCongestionControl = "bbr"
        case .tor:
            server = "127.0.0.1"
            tls.enabled = false
        case .wireguard:
            extra.wgLocalAddresses = ["10.0.0.2/32"]
            extra.wgMtu = 1420
            tls.enabled = false
        case .tailscale:
            extra.tsControlUrl = "https://controlplane.tailscale.com"
            tls.enabled = false
        case .openvpnClient:
            extra.ovpnTransport = "udp"
            extra.ovpnCipher = "aes-256-gcm"
            extra.ovpnTlsAuthMode = "none"
            extra.ovpnMtu = 1400
        case .openconnect:
            extra.ocDtls = true
            extra.ocTokenMode = "none"
            extra.ocMtu = 1400
        case .masque:
            extra.masqueMode = "connect-udp"
            extra.masqueVersion = 3
            extra.masquePath = "/.well-known/masque/udp/{target_host}/{target_port}/"
        case .masqueClient:
            extra.masqueMode = "connect-ip"
            extra.masqueVersion = 3
            extra.masquePath = "/.well-known/masque/ip/*/*/"
            extra.masqueMtu = 1280
        case .http:
            tls.enabled = false
        default:
            break
        }
        return WorkspaceNodeConfig(
            protocolName: rawValue,
            server: server,
            port: defaultPort,
            method: method,
            tls: tls,
            extra: extra
        )
    }
}

public extension WorkspaceDocument {
    var l3EndpointsCount: Int {
        outbounds.filter { WorkspaceNodeProtocol.fromWire($0.node.protocolName)?.isL3Endpoint == true }.count
    }

    var proxyNodesCount: Int {
        outbounds.count - l3EndpointsCount
    }

    /// Creates or updates a manual proxy node / L3 endpoint after strict zero-legacy validation.
    func upsertingManualOutbound(_ candidate: WorkspaceOutbound) throws -> WorkspaceDocument {
        var item = candidate
        item.name = item.name.trimmingCharacters(in: .whitespacesAndNewlines)
        item.node.server = item.node.server.trimmingCharacters(in: .whitespacesAndNewlines)
        if let proto = WorkspaceNodeProtocol.fromWire(item.node.protocolName) {
            item.node.protocolName = proto.rawValue
            if proto == .tor && item.node.server.isEmpty {
                item.node.server = "127.0.0.1"
            }
            if proto == .tailscale {
                item.detourTarget = ""
            }
            if !proto.supportsOnDemand(system: item.node.extra.endpointSystem) {
                item.node.extra.endpointOnDemand = false
            }
        }
        var next = self
        if let idx = next.outbounds.firstIndex(where: { $0.id == item.id }) {
            // Preserve immutable Core tag and existing subscription ownership on edit.
            item.tag = next.outbounds[idx].tag
            item.sortOrder = next.outbounds[idx].sortOrder
            try WorkspaceNodeValidator.validateOrThrow(item, in: next)
            next.outbounds[idx] = item
        } else {
            let existingIDs = Set(next.outbounds.map(\.id))
            if item.id.isEmpty || existingIDs.contains(item.id) {
                item.id = WorkspaceStore.newOutboundID(existing: existingIDs)
            }
            if item.tag.isEmpty {
                item.tag = WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "ob_", id: item.id)
            }
            item.sortOrder = next.outbounds.count
            try WorkspaceNodeValidator.validateOrThrow(item, in: next)
            next.outbounds.append(item)
            if let proxyIdx = next.groups.firstIndex(where: { $0.id == Self.canonicalProxyGroupId }),
               next.groups[proxyIdx].selectedTarget.isEmpty {
                next.groups[proxyIdx].selectedTarget = item.id
            }
        }
        return next
    }

    /// Removes an outbound or L3 endpoint and cleanly repairs group/detour references.
    func removingOutbound(id: String) -> WorkspaceDocument {
        var next = self
        next.outbounds.removeAll { $0.id == id }
        for idx in next.outbounds.indices where next.outbounds[idx].detourTarget == id {
            next.outbounds[idx].detourBroken = true
        }
        for idx in next.groups.indices {
            next.groups[idx].staticMembers.removeAll { $0 == id }
            if next.groups[idx].selectedTarget == id {
                next.groups[idx].selectedTarget = next.outbounds.first?.id ?? ""
            }
        }
        return next
    }
}

public extension WorkspaceStore {
    @discardableResult
    func upsertManualOutbound(_ outbound: WorkspaceOutbound) async throws -> WorkspaceDocument {
        let current = try await loadOrInit()
        let updated = try current.upsertingManualOutbound(outbound)
        return try await save(updated)
    }

    @discardableResult
    func deleteOutbound(id: String) async throws -> WorkspaceDocument {
        let current = try await loadOrInit()
        let updated = current.removingOutbound(id: id)
        return try await save(updated)
    }
}
