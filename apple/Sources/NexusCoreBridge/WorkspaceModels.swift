import Foundation

public enum WorkspaceSchemaError: Error, LocalizedError, Equatable, Sendable {
    case missingSchemaVersion
    case invalidSchemaVersionType
    case unsupportedSchemaVersion(Int)
    case invalidJSON

    public var errorDescription: String? {
        switch self {
        case .missingSchemaVersion: return "Missing required integer workspace schema_version"
        case .invalidSchemaVersionType: return "Invalid workspace schema_version type (expected integer 2)"
        case .unsupportedSchemaVersion(let v): return "Unsupported workspace schema_version: \(v)"
        case .invalidJSON: return "Invalid UTF-8 JSON workspace payload"
        }
    }
}

/// Leaf physical dialer kind matching `src/provider/workspace_types.cppm::WorkspaceOutbound`.
public enum WorkspaceOutboundKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case `protocol` = "protocol"
    case customKdl = "custom_kdl"

    public static func fromWire(_ raw: String) -> WorkspaceOutboundKind {
        let normalized = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return normalized == "custom_kdl" ? .customKdl : .protocol
    }

    public var badgeTitle: String {
        switch self {
        case .protocol: return "出站"
        case .customKdl: return "自定义"
        }
    }
}

/// 1. Leaf physical dialer (`outbounds[]`) with immutable Core `tag` and native leaf-only `detour_target`.
public struct WorkspaceOutbound: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var tag: String
    public var name: String
    public var subscriptionId: String
    public var kind: WorkspaceOutboundKind
    public var node: WorkspaceNodeConfig
    public var customKdl: String
    public var detourTarget: String
    public var detourBroken: Bool
    public var pinned: Bool
    public var sortOrder: Int

    enum CodingKeys: String, CodingKey {
        case id, tag, name, kind, node, pinned
        case subscriptionId = "subscription_id"
        case customKdl = "custom_kdl"
        case detourTarget = "detour_target"
        case detourBroken = "detour_broken"
        case sortOrder = "sort_order"
    }

    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "未命名出站" : trimmed
    }

    public init(
        id: String,
        tag: String = "",
        name: String = "",
        subscriptionId: String = "",
        kind: WorkspaceOutboundKind = .protocol,
        node: WorkspaceNodeConfig = WorkspaceNodeConfig(),
        customKdl: String = "",
        detourTarget: String = "",
        detourBroken: Bool = false,
        pinned: Bool = false,
        sortOrder: Int = 0
    ) {
        self.id = id
        self.tag = tag.isEmpty ? WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "ob_", id: id) : tag
        self.name = name
        self.subscriptionId = subscriptionId
        self.kind = kind
        self.node = node
        self.customKdl = customKdl
        self.detourTarget = detourTarget
        self.detourBroken = detourBroken
        self.pinned = pinned
        self.sortOrder = sortOrder
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedId = (try c.decodeIfPresent(String.self, forKey: .id) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        self.id = decodedId
        let rawTag = (try c.decodeIfPresent(String.self, forKey: .tag) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        self.tag = rawTag.isEmpty ? WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "ob_", id: decodedId) : rawTag
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.subscriptionId = try c.decodeIfPresent(String.self, forKey: .subscriptionId) ?? ""
        let rawKind = try c.decodeIfPresent(String.self, forKey: .kind) ?? WorkspaceOutboundKind.protocol.rawValue
        self.kind = WorkspaceOutboundKind.fromWire(rawKind)
        self.node = try c.decodeIfPresent(WorkspaceNodeConfig.self, forKey: .node) ?? WorkspaceNodeConfig()
        self.customKdl = try c.decodeIfPresent(String.self, forKey: .customKdl) ?? ""
        self.detourTarget = try c.decodeIfPresent(String.self, forKey: .detourTarget) ?? ""
        self.detourBroken = try c.decodeIfPresent(Bool.self, forKey: .detourBroken) ?? false
        self.pinned = try c.decodeIfPresent(Bool.self, forKey: .pinned) ?? false
        self.sortOrder = try c.decodeIfPresent(Int.self, forKey: .sortOrder) ?? 0
    }
}

/// Canonical Layer 1 portable `workspace.json` (`schema_version = 2`).
/// Zero host, path override, telemetry, or WebDAV credential fields.
public struct WorkspaceDocument: Codable, Sendable, Equatable {
    public static let currentSchemaVersion = 2
    public static let canonicalProxyGroupId = "grp_proxy"
    public static let canonicalProxyGroupTag = "proxy"
    public static let syncBlobNameV2 = "nexus-workspace-v2.enc"

    public var schemaVersion: Int
    public var revision: Int64
    public var updatedAtMs: Int64
    public var activeConfigMode: String
    public var activeRoutingSchemeId: String
    public var outbounds: [WorkspaceOutbound]
    public var groups: [WorkspaceGroup]
    public var subscriptions: [WorkspaceSubscriptionItem]
    public var routingSchemes: [WorkspaceRoutingScheme]
    public var dns: WorkspaceDnsConfig
    public var ruleSets: [WorkspaceRuleSetAsset]
    public var httpClients: [WorkspaceHttpClient]
    public var defaultHttpClient: String
    public var rawConfigs: [WorkspaceRawConfig]

    enum CodingKeys: String, CodingKey {
        case revision, outbounds, groups, subscriptions, dns
        case schemaVersion = "schema_version"
        case updatedAtMs = "updated_at_ms"
        case activeConfigMode = "active_config_mode"
        case activeRoutingSchemeId = "active_routing_scheme_id"
        case routingSchemes = "routing_schemes"
        case ruleSets = "rule_sets"
        case httpClients = "http_clients"
        case defaultHttpClient = "default_http_client"
        case rawConfigs = "raw_configs"
    }

    public init(
        schemaVersion: Int = WorkspaceDocument.currentSchemaVersion,
        revision: Int64 = 1,
        updatedAtMs: Int64 = 0,
        activeConfigMode: String = "workspace",
        activeRoutingSchemeId: String = "",
        outbounds: [WorkspaceOutbound] = [],
        groups: [WorkspaceGroup] = [WorkspaceGroup.canonicalProxy()],
        subscriptions: [WorkspaceSubscriptionItem] = [],
        routingSchemes: [WorkspaceRoutingScheme] = WorkspaceDocument.defaultRoutingSchemes(),
        dns: WorkspaceDnsConfig = WorkspaceDnsConfig(),
        ruleSets: [WorkspaceRuleSetAsset] = [],
        httpClients: [WorkspaceHttpClient] = [],
        defaultHttpClient: String = "",
        rawConfigs: [WorkspaceRawConfig] = []
    ) {
        self.schemaVersion = schemaVersion
        self.revision = max(1, revision)
        self.updatedAtMs = max(0, updatedAtMs)
        self.activeConfigMode = activeConfigMode.isEmpty ? "workspace" : activeConfigMode
        let effectiveSchemes = routingSchemes.isEmpty ? Self.defaultRoutingSchemes() : routingSchemes
        self.routingSchemes = effectiveSchemes
        if !activeRoutingSchemeId.isEmpty && effectiveSchemes.contains(where: { $0.id == activeRoutingSchemeId }) {
            self.activeRoutingSchemeId = activeRoutingSchemeId
        } else {
            self.activeRoutingSchemeId = effectiveSchemes.first?.id ?? "rs_default"
        }
        self.outbounds = outbounds
        self.groups = groups.isEmpty ? [WorkspaceGroup.canonicalProxy()] : groups
        self.subscriptions = subscriptions
        self.dns = dns
        self.ruleSets = ruleSets
        self.httpClients = httpClients
        self.defaultHttpClient = defaultHttpClient
        self.rawConfigs = rawConfigs
    }

    public init(from decoder: Decoder) throws {
        let probe = try decoder.container(keyedBy: CodingKeys.self)
        guard probe.contains(.schemaVersion) else {
            throw WorkspaceSchemaError.missingSchemaVersion
        }
        if try probe.decodeNil(forKey: .schemaVersion) {
            throw WorkspaceSchemaError.invalidSchemaVersionType
        }
        let ver: Int
        do {
            ver = try probe.decode(Int.self, forKey: .schemaVersion)
        } catch {
            throw WorkspaceSchemaError.invalidSchemaVersionType
        }
        guard ver == Self.currentSchemaVersion else {
            throw WorkspaceSchemaError.unsupportedSchemaVersion(ver)
        }
        self.schemaVersion = Self.currentSchemaVersion
        self.revision = max(1, try probe.decodeIfPresent(Int64.self, forKey: .revision) ?? 1)
        self.updatedAtMs = max(0, try probe.decodeIfPresent(Int64.self, forKey: .updatedAtMs) ?? 0)
        let mode = (try probe.decodeIfPresent(String.self, forKey: .activeConfigMode) ?? "workspace")
            .trimmingCharacters(in: .whitespacesAndNewlines)
        self.outbounds = try probe.decodeIfPresent([WorkspaceOutbound].self, forKey: .outbounds) ?? []
        let decodedGroups = try probe.decodeIfPresent([WorkspaceGroup].self, forKey: .groups) ?? []
        self.groups = decodedGroups.isEmpty ? [WorkspaceGroup.canonicalProxy()] : decodedGroups
        self.subscriptions = try probe.decodeIfPresent([WorkspaceSubscriptionItem].self, forKey: .subscriptions) ?? []
        let decodedSchemes = try probe.decodeIfPresent([WorkspaceRoutingScheme].self, forKey: .routingSchemes) ?? []
        let effectiveSchemes = decodedSchemes.isEmpty ? Self.defaultRoutingSchemes() : decodedSchemes
        self.routingSchemes = effectiveSchemes
        let rawActiveScheme = try probe.decodeIfPresent(String.self, forKey: .activeRoutingSchemeId) ?? ""
        if !rawActiveScheme.isEmpty && effectiveSchemes.contains(where: { $0.id == rawActiveScheme }) {
            self.activeRoutingSchemeId = rawActiveScheme
        } else {
            self.activeRoutingSchemeId = effectiveSchemes.first?.id ?? "rs_default"
        }
        self.dns = try probe.decodeIfPresent(WorkspaceDnsConfig.self, forKey: .dns) ?? WorkspaceDnsConfig()
        self.ruleSets = try probe.decodeIfPresent([WorkspaceRuleSetAsset].self, forKey: .ruleSets) ?? []
        self.httpClients = try probe.decodeIfPresent([WorkspaceHttpClient].self, forKey: .httpClients) ?? []
        self.defaultHttpClient = try probe.decodeIfPresent(String.self, forKey: .defaultHttpClient) ?? ""
        let decodedRawConfigs = try probe.decodeIfPresent([WorkspaceRawConfig].self, forKey: .rawConfigs) ?? []
        self.rawConfigs = decodedRawConfigs
        // Normalize orphaned `raw_config:<missing-id>` modes to managed `"workspace"` on decode/restore.
        if mode.hasPrefix("raw_config:") {
            let targetId = String(mode.dropFirst("raw_config:".count))
            self.activeConfigMode = decodedRawConfigs.contains(where: { $0.id == targetId }) ? mode : "workspace"
        } else {
            self.activeConfigMode = "workspace"
        }
    }

    public var canonicalProxyGroup: WorkspaceGroup? {
        groups.first(where: { $0.id == Self.canonicalProxyGroupId }) ?? groups.first
    }

    public var activeRawConfig: WorkspaceRawConfig? {
        guard activeConfigMode.hasPrefix("raw_config:") else { return nil }
        let targetId = String(activeConfigMode.dropFirst("raw_config:".count))
        return rawConfigs.first(where: { $0.id == targetId })
    }

    /// Canonical effective active mode: `"raw_config:<id>"` iff that raw config exists, else `"workspace"`.
    public var effectiveActiveConfigMode: String {
        if let raw = activeRawConfig {
            return "raw_config:\(raw.id)"
        }
        return "workspace"
    }

    public mutating func normalizeActiveConfigMode() {
        activeConfigMode = effectiveActiveConfigMode
    }

    public func normalizedForRestore() -> WorkspaceDocument {
        var copy = self
        copy.normalizeActiveConfigMode()
        return copy
    }

    public func activeRoutingScheme() -> WorkspaceRoutingScheme {
        routingSchemes.first(where: { $0.id == activeRoutingSchemeId })
            ?? routingSchemes.first
            ?? Self.defaultRoutingSchemes()[0]
    }

    public func targetDisplayName(for targetRef: String) -> String {
        let norm = WorkspaceTagGenerator.normalizeTargetRef(targetRef)
        if norm == "direct" { return "直连" }
        if norm == "block" { return "拦截" }
        if let grp = groups.first(where: { $0.id == norm || $0.tag == norm }) { return grp.displayName }
        if let ob = outbounds.first(where: { $0.id == norm || $0.tag == norm }) { return ob.displayName }
        if norm.isEmpty { return "代理" }
        if norm.hasPrefix("grp_") { return "未命名策略组" }
        if norm.hasPrefix("ob_") { return "未命名出站" }
        if norm.hasPrefix("raw_") { return "原始配置" }
        if norm.hasPrefix("sub_") { return "未命名订阅" }
        return norm
    }

    /// Returns `true` if setting `outboundId.detourTarget = targetId` violates leaf-only DAG acyclicity.
    public func wouldCreateDetourCycle(outboundId: String, targetId: String) -> Bool {
        if targetId.isEmpty { return false }
        if targetId == outboundId { return true }
        guard outbounds.contains(where: { $0.id == targetId }) else { return true }
        let byId = Dictionary(outbounds.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })
        var visited: Set<String> = [outboundId]
        var current = targetId
        while !current.isEmpty {
            if visited.contains(current) { return true }
            visited.insert(current)
            guard let next = byId[current]?.detourTarget, !next.isEmpty else { break }
            current = next
        }
        return false
    }

    public static func defaultRoutingSchemes() -> [WorkspaceRoutingScheme] {
        [
            WorkspaceRoutingScheme(
                id: "rs_default",
                name: "默认分流",
                domainStrategy: "as-is",
                defaultTarget: canonicalProxyGroupId,
                rules: [
                    WorkspaceRoutingRule(
                        id: "private-lan",
                        enabled: true,
                        locked: true,
                        scope: "both",
                        target: "direct",
                        ips: ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8", "::1/128", "fc00::/7"]
                    ),
                ]
            ),
        ]
    }

    public func encodeCanonicalJSON(pretty: Bool = true) throws -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = pretty ? [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes] : [.sortedKeys, .withoutEscapingSlashes]
        let data = try enc.encode(self)
        guard let text = String(data: data, encoding: .utf8) else { throw WorkspaceSchemaError.invalidJSON }
        return pretty ? text + "\n" : text
    }

    public static func decodeCanonicalJSON(_ rawJSON: String) throws -> WorkspaceDocument {
        guard let data = rawJSON.data(using: .utf8) else { throw WorkspaceSchemaError.invalidJSON }
        try StrictSchemaVersionScanner.validate(data: data, expected: Self.currentSchemaVersion)
        return try JSONDecoder().decode(WorkspaceDocument.self, from: data)
    }
}
