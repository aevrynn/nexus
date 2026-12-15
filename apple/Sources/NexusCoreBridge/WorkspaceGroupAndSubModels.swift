import Foundation

public struct WorkspaceGroupFilter: Codable, Sendable, Equatable {
    public var subscriptionId: String
    public var includeRegex: String
    public var excludeRegex: String

    enum CodingKeys: String, CodingKey {
        case subscriptionId = "subscription_id"
        case includeRegex = "include_regex"
        case excludeRegex = "exclude_regex"
    }

    public init(subscriptionId: String = "*", includeRegex: String = "", excludeRegex: String = "") {
        self.subscriptionId = subscriptionId
        self.includeRegex = includeRegex
        self.excludeRegex = excludeRegex
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.subscriptionId = try c.decodeIfPresent(String.self, forKey: .subscriptionId) ?? ""
        self.includeRegex = try c.decodeIfPresent(String.self, forKey: .includeRegex) ?? ""
        self.excludeRegex = try c.decodeIfPresent(String.self, forKey: .excludeRegex) ?? ""
    }
}

public struct WorkspaceGroupProbe: Codable, Sendable, Equatable {
    public var url: String
    public var intervalMs: Int64
    public var timeoutMs: Int64
    public var toleranceMs: Int
    public var concurrency: Int
    public var idleTimeoutMs: Int64
    public var expectedStatus: String

    enum CodingKeys: String, CodingKey {
        case url, concurrency
        case intervalMs = "interval_ms"
        case timeoutMs = "timeout_ms"
        case toleranceMs = "tolerance_ms"
        case idleTimeoutMs = "idle_timeout_ms"
        case expectedStatus = "expected_status"
    }

    public init(
        url: String = "https://www.gstatic.com/generate_204",
        intervalMs: Int64 = 300_000,
        timeoutMs: Int64 = 5_000,
        toleranceMs: Int = 50,
        concurrency: Int = 8,
        idleTimeoutMs: Int64 = 300_000,
        expectedStatus: String = ""
    ) {
        self.url = url
        self.intervalMs = intervalMs
        self.timeoutMs = timeoutMs
        self.toleranceMs = toleranceMs
        self.concurrency = max(1, concurrency)
        self.idleTimeoutMs = idleTimeoutMs
        self.expectedStatus = expectedStatus
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.url = try c.decodeIfPresent(String.self, forKey: .url) ?? "https://www.gstatic.com/generate_204"
        self.intervalMs = try c.decodeIfPresent(Int64.self, forKey: .intervalMs) ?? 300_000
        self.timeoutMs = try c.decodeIfPresent(Int64.self, forKey: .timeoutMs) ?? 5_000
        self.toleranceMs = try c.decodeIfPresent(Int.self, forKey: .toleranceMs) ?? 50
        self.concurrency = max(1, try c.decodeIfPresent(Int.self, forKey: .concurrency) ?? 8)
        self.idleTimeoutMs = try c.decodeIfPresent(Int64.self, forKey: .idleTimeoutMs) ?? 300_000
        self.expectedStatus = try c.decodeIfPresent(String.self, forKey: .expectedStatus) ?? ""
    }
}

/// 2. Outbound selector/policy group (`groups[]`, 1:1 with Core `OutboundSelector`).
public struct WorkspaceGroup: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var tag: String
    public var name: String
    public var sourceName: String
    public var mode: String
    public var subscriptionId: String
    public var staticMembers: [String]
    public var filters: [WorkspaceGroupFilter]
    public var probe: WorkspaceGroupProbe
    public var interruptExistConnections: Bool
    public var selectedTarget: String
    public var sortOrder: Int

    enum CodingKeys: String, CodingKey {
        case id, tag, name, mode, filters, probe
        case sourceName = "source_name"
        case subscriptionId = "subscription_id"
        case staticMembers = "static_members"
        case interruptExistConnections = "interrupt_exist_connections"
        case selectedTarget = "selected_target"
        case sortOrder = "sort_order"
    }

    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "未命名策略组" : trimmed
    }

    public static func canonicalProxy(selectedTarget: String = "") -> WorkspaceGroup {
        WorkspaceGroup(
            id: WorkspaceDocument.canonicalProxyGroupId,
            tag: WorkspaceDocument.canonicalProxyGroupTag,
            name: "代理",
            mode: "selector",
            filters: [WorkspaceGroupFilter(subscriptionId: "*")],
            selectedTarget: selectedTarget,
            sortOrder: 0
        )
    }

    public init(
        id: String,
        tag: String = "",
        name: String = "",
        sourceName: String = "",
        mode: String = "selector",
        subscriptionId: String = "",
        staticMembers: [String] = [],
        filters: [WorkspaceGroupFilter] = [],
        probe: WorkspaceGroupProbe = WorkspaceGroupProbe(),
        interruptExistConnections: Bool = false,
        selectedTarget: String = "",
        sortOrder: Int = 0
    ) {
        self.id = id
        if id == WorkspaceDocument.canonicalProxyGroupId {
            self.tag = WorkspaceDocument.canonicalProxyGroupTag
        } else {
            self.tag = tag.isEmpty ? WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "grp_", id: id) : tag
        }
        self.name = name
        self.sourceName = sourceName
        self.mode = mode
        self.subscriptionId = subscriptionId
        self.staticMembers = staticMembers
        self.filters = filters
        self.probe = probe
        self.interruptExistConnections = interruptExistConnections
        self.selectedTarget = selectedTarget
        self.sortOrder = sortOrder
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let decodedId = (try c.decodeIfPresent(String.self, forKey: .id) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        self.id = decodedId
        let rawTag = (try c.decodeIfPresent(String.self, forKey: .tag) ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if decodedId == WorkspaceDocument.canonicalProxyGroupId {
            self.tag = WorkspaceDocument.canonicalProxyGroupTag
        } else {
            self.tag = rawTag.isEmpty ? WorkspaceTagGenerator.makeCollisionFreeTag(prefix: "grp_", id: decodedId) : rawTag
        }
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.sourceName = try c.decodeIfPresent(String.self, forKey: .sourceName) ?? ""
        self.mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "selector"
        self.subscriptionId = try c.decodeIfPresent(String.self, forKey: .subscriptionId) ?? ""
        self.staticMembers = try c.decodeIfPresent([String].self, forKey: .staticMembers) ?? []
        self.filters = try c.decodeIfPresent([WorkspaceGroupFilter].self, forKey: .filters) ?? []
        self.probe = try c.decodeIfPresent(WorkspaceGroupProbe.self, forKey: .probe) ?? WorkspaceGroupProbe()
        self.interruptExistConnections = try c.decodeIfPresent(Bool.self, forKey: .interruptExistConnections) ?? false
        self.selectedTarget = try c.decodeIfPresent(String.self, forKey: .selectedTarget) ?? ""
        self.sortOrder = try c.decodeIfPresent(Int.self, forKey: .sortOrder) ?? 0
    }
}

public enum WorkspaceSubscriptionKind: String, Codable, Sendable, Equatable, Hashable, CaseIterable {
    case nodeList = "node_list"
    case fullConfig = "full_config"

    public static func fromWire(_ raw: String) -> WorkspaceSubscriptionKind {
        raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "full_config" ? .fullConfig : .nodeList
    }

    public var badgeTitle: String {
        switch self {
        case .nodeList: return "出站"
        case .fullConfig: return "完整"
        }
    }
}

public struct WorkspaceSubscriptionUsage: Codable, Sendable, Equatable {
    public var uploadBytes: Int64
    public var downloadBytes: Int64
    public var totalBytes: Int64
    public var expireUnixSec: Int64
    public var profileTitle: String
    public var webPageUrl: String
    public var supportUrl: String

    enum CodingKeys: String, CodingKey {
        case uploadBytes = "upload_bytes"
        case downloadBytes = "download_bytes"
        case totalBytes = "total_bytes"
        case expireUnixSec = "expire_unix_sec"
        case profileTitle = "profile_title"
        case webPageUrl = "web_page_url"
        case supportUrl = "support_url"
    }

    public init(
        uploadBytes: Int64 = 0,
        downloadBytes: Int64 = 0,
        totalBytes: Int64 = 0,
        expireUnixSec: Int64 = 0,
        profileTitle: String = "",
        webPageUrl: String = "",
        supportUrl: String = ""
    ) {
        self.uploadBytes = uploadBytes
        self.downloadBytes = downloadBytes
        self.totalBytes = totalBytes
        self.expireUnixSec = expireUnixSec
        self.profileTitle = profileTitle
        self.webPageUrl = webPageUrl
        self.supportUrl = supportUrl
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.uploadBytes = try c.decodeIfPresent(Int64.self, forKey: .uploadBytes) ?? 0
        self.downloadBytes = try c.decodeIfPresent(Int64.self, forKey: .downloadBytes) ?? 0
        self.totalBytes = try c.decodeIfPresent(Int64.self, forKey: .totalBytes) ?? 0
        self.expireUnixSec = try c.decodeIfPresent(Int64.self, forKey: .expireUnixSec) ?? 0
        self.profileTitle = try c.decodeIfPresent(String.self, forKey: .profileTitle) ?? ""
        self.webPageUrl = SubscriptionInfoParser.sanitizeSafeURL(try c.decodeIfPresent(String.self, forKey: .webPageUrl) ?? "")
        self.supportUrl = SubscriptionInfoParser.sanitizeSafeURL(try c.decodeIfPresent(String.self, forKey: .supportUrl) ?? "")
    }

    public var hasQuota: Bool { totalBytes > 0 }
    public var usedBytes: Int64 { max(0, uploadBytes) + max(0, downloadBytes) }
}

/// 3. Remote subscription feed (`subscriptions[]`). Never labeled "Groups".
public struct WorkspaceSubscriptionItem: Codable, Sendable, Equatable, Identifiable {
    public var id: String
    public var name: String
    public var kind: WorkspaceSubscriptionKind
    public var fullConfigMode: String
    public var defaultDetourTarget: String
    public var defaultDetourBroken: Bool
    public var includeRegex: String
    public var excludeRegex: String
    public var url: String
    public var moreUrls: [String]
    public var enabled: Bool
    public var autoUpdateMinutes: Int
    public var userAgent: String
    public var requestHeaders: [String: String]
    public var usage: WorkspaceSubscriptionUsage
    public var updatedAtMs: Int64

    enum CodingKeys: String, CodingKey {
        case id, name, kind, url, enabled, usage
        case fullConfigMode = "full_config_mode"
        case defaultDetourTarget = "default_detour_target"
        case defaultDetourBroken = "default_detour_broken"
        case includeRegex = "include_regex"
        case excludeRegex = "exclude_regex"
        case moreUrls = "more_urls"
        case autoUpdateMinutes = "auto_update_minutes"
        case userAgent = "user_agent"
        case requestHeaders = "request_headers"
        case updatedAtMs = "updated_at_ms"
    }

    public var displayName: String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.isEmpty ? "未命名订阅" : trimmed
    }

    public init(
        id: String,
        name: String = "",
        kind: WorkspaceSubscriptionKind = .nodeList,
        fullConfigMode: String = "imported_graph",
        defaultDetourTarget: String = "",
        defaultDetourBroken: Bool = false,
        includeRegex: String = "",
        excludeRegex: String = "",
        url: String = "",
        moreUrls: [String] = [],
        enabled: Bool = true,
        autoUpdateMinutes: Int = 0,
        userAgent: String = "",
        requestHeaders: [String: String] = [:],
        usage: WorkspaceSubscriptionUsage = WorkspaceSubscriptionUsage(),
        updatedAtMs: Int64 = 0
    ) {
        self.id = id
        self.name = name
        self.kind = kind
        self.fullConfigMode = fullConfigMode
        self.defaultDetourTarget = defaultDetourTarget
        self.defaultDetourBroken = defaultDetourBroken
        self.includeRegex = includeRegex
        self.excludeRegex = excludeRegex
        self.url = url
        self.moreUrls = moreUrls
        self.enabled = enabled
        self.autoUpdateMinutes = autoUpdateMinutes
        self.userAgent = userAgent
        self.requestHeaders = requestHeaders
        self.usage = usage
        self.updatedAtMs = updatedAtMs
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.id = try c.decodeIfPresent(String.self, forKey: .id) ?? ""
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        let rawKind = try c.decodeIfPresent(String.self, forKey: .kind) ?? WorkspaceSubscriptionKind.nodeList.rawValue
        self.kind = WorkspaceSubscriptionKind.fromWire(rawKind)
        self.fullConfigMode = try c.decodeIfPresent(String.self, forKey: .fullConfigMode) ?? "imported_graph"
        self.defaultDetourTarget = try c.decodeIfPresent(String.self, forKey: .defaultDetourTarget) ?? ""
        self.defaultDetourBroken = try c.decodeIfPresent(Bool.self, forKey: .defaultDetourBroken) ?? false
        self.includeRegex = try c.decodeIfPresent(String.self, forKey: .includeRegex) ?? ""
        self.excludeRegex = try c.decodeIfPresent(String.self, forKey: .excludeRegex) ?? ""
        let rawURL = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
        self.url = WorkspaceSecretVault.hasAnyKeychainScheme(rawURL)
            ? rawURL.trimmingCharacters(in: .whitespacesAndNewlines)
            : SubscriptionInfoParser.sanitizeSafeURL(rawURL)
        let rawMore = try c.decodeIfPresent([String].self, forKey: .moreUrls) ?? []
        self.moreUrls = rawMore.compactMap { entry in
            if WorkspaceSecretVault.hasAnyKeychainScheme(entry) {
                let trimmed = entry.trimmingCharacters(in: .whitespacesAndNewlines)
                return trimmed.isEmpty ? nil : trimmed
            }
            let clean = SubscriptionInfoParser.sanitizeSafeURL(entry)
            return clean.isEmpty ? nil : clean
        }
        self.enabled = try c.decodeIfPresent(Bool.self, forKey: .enabled) ?? true
        self.autoUpdateMinutes = try c.decodeIfPresent(Int.self, forKey: .autoUpdateMinutes) ?? 0
        self.userAgent = try c.decodeIfPresent(String.self, forKey: .userAgent) ?? ""
        self.requestHeaders = try c.decodeIfPresent([String: String].self, forKey: .requestHeaders) ?? [:]
        self.usage = try c.decodeIfPresent(WorkspaceSubscriptionUsage.self, forKey: .usage) ?? WorkspaceSubscriptionUsage()
        self.updatedAtMs = try c.decodeIfPresent(Int64.self, forKey: .updatedAtMs) ?? 0
    }
}
