import Foundation

/// Custom DNS upstream entry with optional `detour_target` (`WorkspaceDnsServerEntry`).
public struct WorkspaceDnsServerEntry: Codable, Sendable, Equatable, Identifiable {
    public var id: String { tag }
    public var tag: String
    public var address: String
    public var detourTarget: String
    public var domains: [String]
    public var ruleSets: [String]

    enum CodingKeys: String, CodingKey {
        case tag, address, domains
        case detourTarget = "detour_target"
        case ruleSets = "rule_sets"
    }

    public init(
        tag: String,
        address: String,
        detourTarget: String = "",
        domains: [String] = [],
        ruleSets: [String] = []
    ) {
        self.tag = tag
        self.address = address
        self.detourTarget = detourTarget
        self.domains = domains
        self.ruleSets = ruleSets
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.tag = try c.decodeIfPresent(String.self, forKey: .tag) ?? ""
        self.address = try c.decodeIfPresent(String.self, forKey: .address) ?? ""
        self.detourTarget = try c.decodeIfPresent(String.self, forKey: .detourTarget) ?? ""
        self.domains = try c.decodeIfPresent([String].self, forKey: .domains) ?? []
        self.ruleSets = try c.decodeIfPresent([String].self, forKey: .ruleSets) ?? []
    }
}

/// Helper decoding `hosts` values encoded as either a single IP string or an array of IPs.
private enum FlexibleHostValue: Decodable {
    case single(String)
    case list([String])

    init(from decoder: Decoder) throws {
        let single = try decoder.singleValueContainer()
        if let s = try? single.decode(String.self) {
            self = .single(s)
        } else if let arr = try? single.decode([String].self) {
            self = .list(arr)
        } else {
            self = .single("")
        }
    }

    var primaryValue: String {
        switch self {
        case .single(let s): return s
        case .list(let arr):
            return arr.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
                .joined(separator: ", ")
        }
    }
}

/// Canonical Layer 1 v2 Simple DNS config (removed 3 dead v1 toggles; added `remote_detour_target` & `custom_servers`).
public struct WorkspaceSimpleDnsConfig: Codable, Sendable, Equatable {
    public var bootstrapDns: String
    public var directDns: [String]
    public var remoteDns: [String]
    public var remoteDetourTarget: String
    public var customServers: [WorkspaceDnsServerEntry]
    public var fakeIpEnabled: Bool
    public var fakeIpV4Pool: String
    public var fakeIpV6Pool: String
    public var blockAaaa: Bool
    public var blockSvcbHttps: Bool
    public var serveStaleSeconds: Int
    public var useSystemHosts: Bool
    public var hosts: [String: String]
    public var strategy: String

    enum CodingKeys: String, CodingKey {
        case hosts, strategy
        case bootstrapDns = "bootstrap_dns"
        case directDns = "direct_dns"
        case remoteDns = "remote_dns"
        case remoteDetourTarget = "remote_detour_target"
        case customServers = "custom_servers"
        case fakeIpEnabled = "fake_ip_enabled"
        case fakeIpV4Pool = "fake_ip_v4_pool"
        case fakeIpV6Pool = "fake_ip_v6_pool"
        case blockAaaa = "block_aaaa"
        case blockSvcbHttps = "block_svcb_https"
        case serveStaleSeconds = "serve_stale_seconds"
        case useSystemHosts = "use_system_hosts"
    }

    public init(
        bootstrapDns: String = "223.5.5.5",
        directDns: [String] = ["local", "223.5.5.5"],
        remoteDns: [String] = ["https://1.1.1.1/dns-query"],
        remoteDetourTarget: String = WorkspaceDocument.canonicalProxyGroupId,
        customServers: [WorkspaceDnsServerEntry] = [],
        fakeIpEnabled: Bool = false,
        fakeIpV4Pool: String = "198.18.0.0/16",
        fakeIpV6Pool: String = "2001:2::/48",
        blockAaaa: Bool = false,
        blockSvcbHttps: Bool = false,
        serveStaleSeconds: Int = 0,
        useSystemHosts: Bool = true,
        hosts: [String: String] = [:],
        strategy: String = "prefer_ipv4"
    ) {
        self.bootstrapDns = bootstrapDns
        self.directDns = directDns
        self.remoteDns = remoteDns
        self.remoteDetourTarget = WorkspaceTagGenerator.normalizeTargetRef(remoteDetourTarget)
        self.customServers = customServers
        self.fakeIpEnabled = fakeIpEnabled
        self.fakeIpV4Pool = fakeIpV4Pool
        self.fakeIpV6Pool = fakeIpV6Pool
        self.blockAaaa = blockAaaa
        self.blockSvcbHttps = blockSvcbHttps
        self.serveStaleSeconds = serveStaleSeconds
        self.useSystemHosts = useSystemHosts
        self.hosts = hosts
        self.strategy = strategy
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.bootstrapDns = try c.decodeIfPresent(String.self, forKey: .bootstrapDns) ?? "223.5.5.5"
        let direct = try c.decodeIfPresent([String].self, forKey: .directDns) ?? []
        self.directDns = direct.isEmpty ? ["local", "223.5.5.5"] : direct
        let remote = try c.decodeIfPresent([String].self, forKey: .remoteDns) ?? []
        self.remoteDns = remote.isEmpty ? ["https://1.1.1.1/dns-query"] : remote
        let rawDetour = try c.decodeIfPresent(String.self, forKey: .remoteDetourTarget) ?? WorkspaceDocument.canonicalProxyGroupId
        self.remoteDetourTarget = WorkspaceTagGenerator.normalizeTargetRef(rawDetour)
        self.customServers = try c.decodeIfPresent([WorkspaceDnsServerEntry].self, forKey: .customServers) ?? []
        self.fakeIpEnabled = try c.decodeIfPresent(Bool.self, forKey: .fakeIpEnabled) ?? false
        self.fakeIpV4Pool = try c.decodeIfPresent(String.self, forKey: .fakeIpV4Pool) ?? "198.18.0.0/16"
        self.fakeIpV6Pool = try c.decodeIfPresent(String.self, forKey: .fakeIpV6Pool) ?? "2001:2::/48"
        self.blockAaaa = try c.decodeIfPresent(Bool.self, forKey: .blockAaaa) ?? false
        self.blockSvcbHttps = try c.decodeIfPresent(Bool.self, forKey: .blockSvcbHttps) ?? false
        self.serveStaleSeconds = try c.decodeIfPresent(Int.self, forKey: .serveStaleSeconds) ?? 0
        self.useSystemHosts = try c.decodeIfPresent(Bool.self, forKey: .useSystemHosts) ?? true
        let rawHosts = try c.decodeIfPresent([String: FlexibleHostValue].self, forKey: .hosts) ?? [:]
        var resolved: [String: String] = [:]
        for (host, val) in rawHosts {
            let trimmedKey = host.trimmingCharacters(in: .whitespacesAndNewlines)
            let addr = val.primaryValue.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedKey.isEmpty && !addr.isEmpty { resolved[trimmedKey] = addr }
        }
        self.hosts = resolved
        self.strategy = try c.decodeIfPresent(String.self, forKey: .strategy) ?? "prefer_ipv4"
    }

    /// Parses an RFC 4291 IPv6 literal into 16 big-endian bytes without DNS resolution.
    public static func parseIpv6Bytes(_ raw: String) -> [UInt8]? {
        var text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if text.hasPrefix("[") && text.hasSuffix("]") {
            text = String(text.dropFirst().dropLast())
        }
        guard !text.isEmpty, text.contains(":"), !text.contains("%") else { return nil }

        func parseGroups(_ segment: Substring) -> [UInt16]? {
            if segment.isEmpty { return [] }
            let parts = segment.split(separator: ":", omittingEmptySubsequences: false)
            var out: [UInt16] = []
            out.reserveCapacity(parts.count + 1)
            for (idx, part) in parts.enumerated() {
                guard !part.isEmpty else { return nil }
                if part.contains(".") {
                    guard idx == parts.count - 1 else { return nil }
                    let v4 = part.split(separator: ".", omittingEmptySubsequences: false)
                    guard v4.count == 4 else { return nil }
                    var octets: [UInt8] = []
                    for o in v4 {
                        guard let val = UInt8(o) else { return nil }
                        octets.append(val)
                    }
                    out.append((UInt16(octets[0]) << 8) | UInt16(octets[1]))
                    out.append((UInt16(octets[2]) << 8) | UInt16(octets[3]))
                } else {
                    guard part.count <= 4, let val = UInt16(part, radix: 16) else { return nil }
                    out.append(val)
                }
            }
            return out
        }

        let groups: [UInt16]
        if let dcRange = text.range(of: "::") {
            let tail = text[dcRange.upperBound...]
            if tail.contains("::") { return nil }
            guard let head = parseGroups(text[..<dcRange.lowerBound]),
                  let rest = parseGroups(tail) else { return nil }
            let missing = 8 - head.count - rest.count
            guard missing >= 1 else { return nil }
            groups = head + Array(repeating: UInt16(0), count: missing) + rest
        } else {
            guard let parsed = parseGroups(text[...]), parsed.count == 8 else { return nil }
            groups = parsed
        }

        var bytes: [UInt8] = []
        bytes.reserveCapacity(16)
        for g in groups {
            bytes.append(UInt8((g >> 8) & 0xFF))
            bytes.append(UInt8(g & 0xFF))
        }
        return bytes
    }

    /// Validates a FakeIP IPv6 pool CIDR matching Core (`fc00::/7` `/7../96`, RFC 5180 `2001:2::/48` `/48../96`, or RFC 6666 `100::/64` `/64../96`).
    public static func isValidFakeIpv6Pool(_ cidr: String) -> Bool {
        let trimmed = cidr.trimmingCharacters(in: .whitespacesAndNewlines)
        let parts = trimmed.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 2,
              let bytes = parseIpv6Bytes(String(parts[0])),
              let prefix = Int(parts[1]),
              prefix <= 96
        else { return false }
        let isUla = prefix >= 7 && (bytes[0] & 0xFE) == 0xFC
        let isRfc5180 = prefix >= 48 && bytes[0] == 0x20 && bytes[1] == 0x01 && bytes[2] == 0x00 && bytes[3] == 0x02 && bytes[4] == 0x00 && bytes[5] == 0x00
        let isRfc6666 = prefix >= 64 && bytes[0] == 0x01 && bytes[1...7].allSatisfy { $0 == 0 }
        guard isUla || isRfc5180 || isRfc6666 else { return false }
        for bit in prefix..<128 {
            if (bytes[bit / 8] & UInt8(0x80 >> (bit % 8))) != 0 { return false }
        }
        return true
    }
}

public struct WorkspaceDnsConfig: Codable, Sendable, Equatable {
    public var mode: String
    public var simple: WorkspaceSimpleDnsConfig
    public var rawKdl: String

    enum CodingKeys: String, CodingKey {
        case mode, simple
        case rawKdl = "raw_kdl"
    }

    public init(mode: String = "simple", simple: WorkspaceSimpleDnsConfig = WorkspaceSimpleDnsConfig(), rawKdl: String = "") {
        self.mode = mode
        self.simple = simple
        self.rawKdl = rawKdl
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "simple"
        self.simple = try c.decodeIfPresent(WorkspaceSimpleDnsConfig.self, forKey: .simple) ?? WorkspaceSimpleDnsConfig()
        self.rawKdl = try c.decodeIfPresent(String.self, forKey: .rawKdl) ?? ""
    }

    public var displayModeTitle: String {
        switch mode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "simple", "": return "标准模式"
        default: return "自定义 DNS"
        }
    }
}
