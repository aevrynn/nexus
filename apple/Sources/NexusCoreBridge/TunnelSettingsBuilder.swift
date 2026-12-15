import Foundation
#if canImport(NetworkExtension)
import NetworkExtension
#endif

/// Optional HTTP/HTTPS proxy settings applied to `NEPacketTunnelNetworkSettings.proxySettings`
/// when Apple TUN `platform.http-proxy` is configured (aligned with Android `NexusVpnService`).
public struct AppleTunnelHttpProxyConfig: Sendable, Codable, Equatable {
    public static let defaultBypassDomains: [String] = [
        "localhost",
        "127.0.0.1",
        "::1",
        "*.local",
        "10.0.0.0/8",
        "172.16.0.0/12",
        "192.168.0.0/16",
    ]

    public let enabled: Bool
    public let host: String
    public let port: Int
    public let bypassDomains: [String]
    public let matchDomains: [String]

    public init(
        enabled: Bool = true,
        host: String,
        port: Int,
        bypassDomains: [String] = [],
        matchDomains: [String] = []
    ) {
        self.enabled = enabled
        self.host = host.trimmingCharacters(in: .whitespacesAndNewlines)
        self.port = port
        self.bypassDomains = bypassDomains.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
        self.matchDomains = matchDomains.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }.filter { !$0.isEmpty }
    }

    public var isEffective: Bool {
        enabled && !host.isEmpty && (1...65535).contains(port)
    }

    public var effectiveBypassDomains: [String] {
        bypassDomains.isEmpty ? Self.defaultBypassDomains : bypassDomains
    }

    /// Derives optional TUN `NEProxySettings` configuration from `AppleHostConfig` when enabled.
    public static func fromHostConfig(_ config: AppleHostConfig) -> AppleTunnelHttpProxyConfig? {
        guard config.desktop.tunHttpProxyEnabled, config.desktop.enableMixed else { return nil }
        guard let (host, port) = parseHostPort(config.desktop.mixedListen) else { return nil }
        return AppleTunnelHttpProxyConfig(
            enabled: true,
            host: host,
            port: port,
            bypassDomains: config.desktop.tunHttpProxyBypass
        )
    }

    public static func parseHostPort(_ listen: String) -> (host: String, port: Int)? {
        AppleHostInboundValidation.parseListenEndpoint(listen)
    }
}

public struct AppleTunnelProfile: Sendable, Codable, Equatable {
    /// Apple utun headroom ceiling (4096 - UTUN_IF_HEADROOM_SIZE = 4064); exceeding this triggers a severe NE throughput cliff.
    public static let maxSafeMtu = 4064

    public let tunnelRemoteAddress: String
    public let ipv4Address: String
    public let ipv4SubnetMask: String
    public let ipv6Address: String
    public let ipv6PrefixLength: Int
    public let dnsServers: [String]
    public let mtu: Int
    public let excludePrivateNetworks: Bool
    public let preserveMdnsBonjour: Bool
    public let httpProxy: AppleTunnelHttpProxyConfig?
    public let fakeIpV4Pool: String
    public let fakeIpV6Pool: String
    public let includeFakeIpRoutes: Bool
    public let extraExcludedRoutes: [String]

    enum CodingKeys: String, CodingKey {
        case tunnelRemoteAddress = "tunnel_remote_address"
        case ipv4Address = "ipv4_address"
        case ipv4SubnetMask = "ipv4_subnet_mask"
        case ipv6Address = "ipv6_address"
        case ipv6PrefixLength = "ipv6_prefix_length"
        case dnsServers = "dns_servers"
        case mtu
        case excludePrivateNetworks = "exclude_private_networks"
        case preserveMdnsBonjour = "preserve_mdns_bonjour"
        case httpProxy = "http_proxy"
        case fakeIpV4Pool = "fake_ip_v4_pool"
        case fakeIpV6Pool = "fake_ip_v6_pool"
        case includeFakeIpRoutes = "include_fake_ip_routes"
        case extraExcludedRoutes = "extra_excluded_routes"
    }

    public init(
        tunnelRemoteAddress: String = "127.0.0.1",
        ipv4Address: String = "172.19.0.1",
        ipv4SubnetMask: String = "255.255.255.252",
        ipv6Address: String = "fdfe:dcba:9876::1",
        ipv6PrefixLength: Int = 126,
        dnsServers: [String] = ["172.19.0.2", "fdfe:dcba:9876::2"],
        mtu: Int = AppleTunnelProfile.maxSafeMtu,
        excludePrivateNetworks: Bool = true,
        preserveMdnsBonjour: Bool = true,
        httpProxy: AppleTunnelHttpProxyConfig? = nil,
        fakeIpV4Pool: String = "198.18.0.0/16",
        fakeIpV6Pool: String = "2001:2::/48",
        includeFakeIpRoutes: Bool = true,
        extraExcludedRoutes: [String] = []
    ) {
        self.tunnelRemoteAddress = tunnelRemoteAddress
        self.ipv4Address = ipv4Address
        self.ipv4SubnetMask = ipv4SubnetMask
        self.ipv6Address = ipv6Address
        self.ipv6PrefixLength = ipv6PrefixLength
        self.dnsServers = dnsServers
        self.mtu = min(max(mtu, 1280), AppleTunnelProfile.maxSafeMtu)
        self.excludePrivateNetworks = excludePrivateNetworks
        self.preserveMdnsBonjour = preserveMdnsBonjour
        self.httpProxy = httpProxy
        self.fakeIpV4Pool = fakeIpV4Pool.trimmingCharacters(in: .whitespacesAndNewlines)
        self.fakeIpV6Pool = fakeIpV6Pool.trimmingCharacters(in: .whitespacesAndNewlines)
        self.includeFakeIpRoutes = includeFakeIpRoutes
        self.extraExcludedRoutes = extraExcludedRoutes
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.init(
            tunnelRemoteAddress: try c.decodeIfPresent(String.self, forKey: .tunnelRemoteAddress) ?? "127.0.0.1",
            ipv4Address: try c.decodeIfPresent(String.self, forKey: .ipv4Address) ?? "172.19.0.1",
            ipv4SubnetMask: try c.decodeIfPresent(String.self, forKey: .ipv4SubnetMask) ?? "255.255.255.252",
            ipv6Address: try c.decodeIfPresent(String.self, forKey: .ipv6Address) ?? "fdfe:dcba:9876::1",
            ipv6PrefixLength: try c.decodeIfPresent(Int.self, forKey: .ipv6PrefixLength) ?? 126,
            dnsServers: try c.decodeIfPresent([String].self, forKey: .dnsServers) ?? ["172.19.0.2", "fdfe:dcba:9876::2"],
            mtu: try c.decodeIfPresent(Int.self, forKey: .mtu) ?? AppleTunnelProfile.maxSafeMtu,
            excludePrivateNetworks: try c.decodeIfPresent(Bool.self, forKey: .excludePrivateNetworks) ?? true,
            preserveMdnsBonjour: try c.decodeIfPresent(Bool.self, forKey: .preserveMdnsBonjour) ?? true,
            httpProxy: try c.decodeIfPresent(AppleTunnelHttpProxyConfig.self, forKey: .httpProxy),
            fakeIpV4Pool: try c.decodeIfPresent(String.self, forKey: .fakeIpV4Pool) ?? "198.18.0.0/16",
            fakeIpV6Pool: try c.decodeIfPresent(String.self, forKey: .fakeIpV6Pool) ?? "2001:2::/48",
            includeFakeIpRoutes: try c.decodeIfPresent(Bool.self, forKey: .includeFakeIpRoutes) ?? true,
            extraExcludedRoutes: try c.decodeIfPresent([String].self, forKey: .extraExcludedRoutes) ?? []
        )
    }

    /// Derives a configured `AppleTunnelProfile` from Layer 3 host TUN settings and optional DNS FakeIP pools.
    public static func from(
        hostConfig: AppleHostConfig,
        dns: WorkspaceSimpleDnsConfig? = nil
    ) -> AppleTunnelProfile {
        let parsedV4 = parseIPv4CIDR(hostConfig.desktop.tunInet4)
        let v4Addr = parsedV4?.host ?? "172.19.0.1"
        let v4Mask = parsedV4?.mask ?? "255.255.255.252"
        let parsedV6 = parseIPv6CIDR(hostConfig.desktop.tunInet6)
        let v6Addr = parsedV6?.address ?? "fdfe:dcba:9876::1"
        let v6Prefix = parsedV6?.prefix ?? 126
        var dnsList: [String] = []
        if let dnsV4 = derivePeerIPv4(v4Addr) { dnsList.append(dnsV4) }
        if let dnsV6 = derivePeerIPv6(v6Addr) { dnsList.append(dnsV6) }
        if dnsList.isEmpty { dnsList = ["172.19.0.2", "fdfe:dcba:9876::2"] }
        let v4Pool = dns?.fakeIpV4Pool.trimmingCharacters(in: .whitespacesAndNewlines) ?? "198.18.0.0/16"
        let v6Pool = dns?.fakeIpV6Pool.trimmingCharacters(in: .whitespacesAndNewlines) ?? "2001:2::/48"
        return AppleTunnelProfile(
            ipv4Address: v4Addr,
            ipv4SubnetMask: v4Mask,
            ipv6Address: v6Addr,
            ipv6PrefixLength: v6Prefix,
            dnsServers: dnsList,
            mtu: hostConfig.desktop.tunMtu,
            excludePrivateNetworks: hostConfig.desktop.tunRouteExcludePrivate,
            httpProxy: AppleTunnelHttpProxyConfig.fromHostConfig(hostConfig),
            fakeIpV4Pool: v4Pool.isEmpty ? "198.18.0.0/16" : v4Pool,
            fakeIpV6Pool: v6Pool.isEmpty ? "2001:2::/48" : v6Pool,
            includeFakeIpRoutes: dns?.fakeIpEnabled ?? true,
            extraExcludedRoutes: hostConfig.desktop.tunRouteExclude
        )
    }

    /// Explicit IPv4 included routes: default route plus TUN DNS host routes and FakeIP pool
    /// so private-network exclusions (`172.16.0.0/12`, etc.) never blackhole TUN DNS or FakeIP traffic.
    public func ipv4IncludedRoutes() -> [(address: String, mask: String)] {
        var routes: [(String, String)] = [("0.0.0.0", "0.0.0.0")]
        var seen: Set<String> = ["0.0.0.0/0.0.0.0"]
        func add(_ addr: String, _ mask: String) {
            let key = "\(addr)/\(mask)"
            if seen.insert(key).inserted { routes.append((addr, mask)) }
        }
        for server in dnsServers where Self.parseIPv4Octets(server) != nil {
            add(server.trimmingCharacters(in: .whitespacesAndNewlines), "255.255.255.255")
        }
        if includeFakeIpRoutes, let pool = Self.parseIPv4CIDR(fakeIpV4Pool) {
            add(pool.network, pool.mask)
        }
        return routes
    }

    /// Explicit IPv6 included routes: default route plus TUN DNS host routes and FakeIP IPv6 pool
    /// so `fc00::/7` private-network exclusion never blackholes IPv6 FakeIP (`fc00::/18`) or TUN DNS (`fdfe:...::2`).
    public func ipv6IncludedRoutes() -> [(address: String, prefix: Int)] {
        var routes: [(String, Int)] = [("::", 0)]
        var seen: Set<String> = ["::/0"]
        func add(_ addr: String, _ prefix: Int) {
            let key = "\(addr.lowercased())/\(prefix)"
            if seen.insert(key).inserted { routes.append((addr, prefix)) }
        }
        for server in dnsServers where WorkspaceSimpleDnsConfig.parseIpv6Bytes(server) != nil {
            add(server.trimmingCharacters(in: .whitespacesAndNewlines), 128)
        }
        if includeFakeIpRoutes, let pool = Self.parseIPv6CIDR(fakeIpV6Pool) {
            add(pool.address, pool.prefix)
        }
        return routes
    }

    /// Standard IPv4 exclusions that keep LAN, AirDrop/Bonjour (224.0.0.251), and link-local working.
    public func ipv4ExcludedRoutes() -> [(address: String, mask: String)] {
        var routes: [(String, String)] = []
        if excludePrivateNetworks {
            routes.append(contentsOf: [
                ("10.0.0.0", "255.0.0.0"),
                ("100.64.0.0", "255.192.0.0"),
                ("127.0.0.0", "255.0.0.0"),
                ("169.254.0.0", "255.255.0.0"),
                ("172.16.0.0", "255.240.0.0"),
                ("192.168.0.0", "255.255.0.0"),
            ])
        }
        if preserveMdnsBonjour {
            routes.append(("224.0.0.251", "255.255.255.255"))
        }
        for raw in extraExcludedRoutes {
            if let cidr = Self.parseIPv4CIDR(raw) {
                routes.append((cidr.network, cidr.mask))
            }
        }
        return routes
    }

    public func ipv6ExcludedRoutes() -> [(address: String, prefix: Int)] {
        var routes: [(String, Int)] = []
        if excludePrivateNetworks {
            routes.append(contentsOf: [
                ("::1", 128),
                ("fc00::", 7),
                ("fe80::", 10),
            ])
        }
        if preserveMdnsBonjour {
            routes.append(("ff02::fb", 128))
        }
        for raw in extraExcludedRoutes {
            if let cidr = Self.parseIPv6CIDR(raw) {
                routes.append((cidr.address, cidr.prefix))
            }
        }
        return routes
    }

    internal static func parseIPv4Octets(_ raw: String) -> [UInt8]? {
        let parts = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(4)
        for p in parts {
            guard !p.isEmpty, p.allSatisfy({ $0.isASCII && $0.isNumber }), let v = UInt8(p) else { return nil }
            out.append(v)
        }
        return out
    }

    internal static func parseIPv4CIDR(_ raw: String) -> (host: String, network: String, mask: String, prefix: Int)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2,
              let octets = parseIPv4Octets(String(parts[0]))
        else { return nil }
        let prefix = parts.count == 2 ? (Int(parts[1]) ?? -1) : 32
        guard (0...32).contains(prefix) else { return nil }
        let maskBits: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << UInt32(32 - prefix))
        let addrBits: UInt32 = (UInt32(octets[0]) << 24) | (UInt32(octets[1]) << 16)
            | (UInt32(octets[2]) << 8) | UInt32(octets[3])
        let netBits = addrBits & maskBits
        func fmt(_ v: UInt32) -> String {
            "\((v >> 24) & 0xFF).\((v >> 16) & 0xFF).\((v >> 8) & 0xFF).\(v & 0xFF)"
        }
        return (fmt(addrBits), fmt(netBits), fmt(maskBits), prefix)
    }

    internal static func parseIPv6CIDR(_ raw: String) -> (address: String, prefix: Int)? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 1 || parts.count == 2 else { return nil }
        let addr = String(parts[0]).trimmingCharacters(in: .whitespacesAndNewlines)
        guard WorkspaceSimpleDnsConfig.parseIpv6Bytes(addr) != nil else { return nil }
        let prefix = parts.count == 2 ? (Int(parts[1]) ?? -1) : 128
        guard (0...128).contains(prefix) else { return nil }
        return (addr, prefix)
    }

    private static func derivePeerIPv4(_ host: String) -> String? {
        guard var octets = parseIPv4Octets(host) else { return nil }
        if octets[3] == 1 { octets[3] = 2 } else if octets[3] < 254 { octets[3] += 1 }
        return "\(octets[0]).\(octets[1]).\(octets[2]).\(octets[3])"
    }

    private static func derivePeerIPv6(_ host: String) -> String? {
        let trimmed = host.trimmingCharacters(in: .whitespacesAndNewlines)
        guard WorkspaceSimpleDnsConfig.parseIpv6Bytes(trimmed) != nil else { return nil }
        if trimmed.hasSuffix("::1") { return String(trimmed.dropLast()) + "2" }
        return nil
    }
}

#if canImport(NetworkExtension)
public enum TunnelSettingsBuilder {
    /// Produces NEPacketTunnelNetworkSettings for macOS/iOS NEPacketTunnelProvider (Stage B).
    public static func build(from profile: AppleTunnelProfile) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: profile.tunnelRemoteAddress)
        settings.mtu = NSNumber(value: profile.mtu)

        let v4 = NEIPv4Settings(addresses: [profile.ipv4Address], subnetMasks: [profile.ipv4SubnetMask])
        v4.includedRoutes = profile.ipv4IncludedRoutes().map { route in
            (route.address == "0.0.0.0" && route.mask == "0.0.0.0")
                ? NEIPv4Route.default()
                : NEIPv4Route(destinationAddress: route.address, subnetMask: route.mask)
        }
        v4.excludedRoutes = profile.ipv4ExcludedRoutes().map {
            NEIPv4Route(destinationAddress: $0.address, subnetMask: $0.mask)
        }
        settings.ipv4Settings = v4

        let v6 = NEIPv6Settings(
            addresses: [profile.ipv6Address],
            networkPrefixLengths: [NSNumber(value: profile.ipv6PrefixLength)]
        )
        v6.includedRoutes = profile.ipv6IncludedRoutes().map { route in
            (route.address == "::" && route.prefix == 0)
                ? NEIPv6Route.default()
                : NEIPv6Route(destinationAddress: route.address, networkPrefixLength: NSNumber(value: route.prefix))
        }
        v6.excludedRoutes = profile.ipv6ExcludedRoutes().map {
            NEIPv6Route(destinationAddress: $0.address, networkPrefixLength: NSNumber(value: $0.prefix))
        }
        settings.ipv6Settings = v6

        let dns = NEDNSSettings(servers: profile.dnsServers)
        // Empty string captures all DNS domains into the tunnel and auto-restores on teardown.
        dns.matchDomains = [""]
        settings.dnsSettings = dns

        if let proxy = profile.httpProxy, proxy.isEffective {
            let proxySettings = NEProxySettings()
            let server = NEProxyServer(address: proxy.host, port: proxy.port)
            proxySettings.httpEnabled = true
            proxySettings.httpServer = server
            proxySettings.httpsEnabled = true
            proxySettings.httpsServer = server
            proxySettings.excludeSimpleHostnames = true
            proxySettings.exceptionList = proxy.effectiveBypassDomains
            if !proxy.matchDomains.isEmpty {
                proxySettings.matchDomains = proxy.matchDomains
            }
            settings.proxySettings = proxySettings
        }
        return settings
    }
}
#endif
