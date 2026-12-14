import Foundation

public struct RuleMetric: Sendable, Equatable, Codable, Identifiable {
    public var id: String { "\(index):\(type):\(target)" }
    public let index: Int
    public let type: String
    public let action: String
    public let target: String
    public let targetDisplayName: String?
    public let summary: String

    public var targetDisplayTitle: String {
        let trimmed = targetDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        if !trimmed.isEmpty { return trimmed }
        return target.isEmpty ? action : target
    }

    enum CodingKeys: String, CodingKey {
        case index, type, action, target, summary
        case targetDisplayName = "target_display_name"
    }

    public init(
        index: Int,
        type: String,
        action: String,
        target: String,
        targetDisplayName: String? = nil,
        summary: String
    ) {
        self.index = index
        self.type = type
        self.action = action
        self.target = target
        self.targetDisplayName = targetDisplayName
        self.summary = summary
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.index = try c.decodeIfPresent(Int.self, forKey: .index) ?? 0
        self.type = try c.decodeIfPresent(String.self, forKey: .type) ?? ""
        self.action = try c.decodeIfPresent(String.self, forKey: .action) ?? ""
        self.target = try c.decodeIfPresent(String.self, forKey: .target) ?? ""
        self.targetDisplayName = try c.decodeIfPresent(String.self, forKey: .targetDisplayName)
        self.summary = try c.decodeIfPresent(String.self, forKey: .summary) ?? ""
    }
}

public struct DnsQueryAnswer: Sendable, Equatable, Codable, Identifiable {
    public var id: String { "\(name)|\(type)|\(ttl)|\(data)" }
    public let name: String
    public let type: String
    public let ttl: UInt32
    public let data: String

    enum CodingKeys: String, CodingKey {
        case name, type, ttl, data
    }

    public init(name: String, type: String, ttl: UInt32, data: String) {
        self.name = name
        self.type = type
        self.ttl = ttl
        self.data = data
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.type = try c.decodeIfPresent(String.self, forKey: .type) ?? ""
        self.ttl = try c.decodeIfPresent(UInt32.self, forKey: .ttl) ?? 0
        self.data = try c.decodeIfPresent(String.self, forKey: .data) ?? ""
    }
}

public struct DnsQueryResponse: Sendable, Equatable, Codable {
    public let name: String
    public let type: String
    public let rcode: Int
    public let rcodeName: String
    public let ttl: UInt32
    public let elapsedMs: UInt64
    public let answers: [DnsQueryAnswer]
    public let state: String

    enum CodingKeys: String, CodingKey {
        case name, type, rcode, ttl, answers, state
        case rcodeName = "rcode_name"
        case elapsedMs = "elapsed_ms"
    }

    public init(
        name: String,
        type: String,
        rcode: Int = 0,
        rcodeName: String = "NOERROR",
        ttl: UInt32 = 0,
        elapsedMs: UInt64 = 0,
        answers: [DnsQueryAnswer] = [],
        state: String = "ok"
    ) {
        self.name = name
        self.type = type
        self.rcode = rcode
        self.rcodeName = rcodeName
        self.ttl = ttl
        self.elapsedMs = elapsedMs
        self.answers = answers
        self.state = state
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.name = try c.decodeIfPresent(String.self, forKey: .name) ?? ""
        self.type = try c.decodeIfPresent(String.self, forKey: .type) ?? "A"
        self.rcode = try c.decodeIfPresent(Int.self, forKey: .rcode) ?? 0
        self.rcodeName = try c.decodeIfPresent(String.self, forKey: .rcodeName) ?? ""
        self.ttl = try c.decodeIfPresent(UInt32.self, forKey: .ttl) ?? 0
        self.elapsedMs = HttpControlClient.decodeFlexibleUInt64(c, key: .elapsedMs)
        self.answers = try c.decodeIfPresent([DnsQueryAnswer].self, forKey: .answers) ?? []
        self.state = try c.decodeIfPresent(String.self, forKey: .state) ?? "ok"
    }
}

public struct FakeIpFlushResult: Sendable, Equatable, Codable {
    public let flushed: UInt64
    public let fakeip: Bool

    enum CodingKeys: String, CodingKey {
        case flushed, fakeip
    }

    public init(flushed: UInt64 = 0, fakeip: Bool = true) {
        self.flushed = flushed
        self.fakeip = fakeip
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.flushed = HttpControlClient.decodeFlexibleUInt64(c, key: .flushed)
        self.fakeip = try c.decodeIfPresent(Bool.self, forKey: .fakeip) ?? true
    }
}

public struct OutboundProbeResult: Sendable, Equatable, Codable {
    public let outbound: String
    public let resolvedOutbound: String
    public let state: String
    public let latencyMs: Int64?
    public let statusCode: Int?
    public let url: String

    enum CodingKeys: String, CodingKey {
        case outbound, state, url
        case resolvedOutbound = "resolved_outbound"
        case latencyMs = "latency_ms"
        case statusCode = "status_code"
    }

    public init(
        outbound: String,
        resolvedOutbound: String = "",
        state: String,
        latencyMs: Int64? = nil,
        statusCode: Int? = nil,
        url: String = ""
    ) {
        self.outbound = outbound
        self.resolvedOutbound = resolvedOutbound
        self.state = state
        self.latencyMs = latencyMs
        self.statusCode = statusCode
        self.url = url
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.outbound = try c.decodeIfPresent(String.self, forKey: .outbound) ?? ""
        self.resolvedOutbound = try c.decodeIfPresent(String.self, forKey: .resolvedOutbound) ?? ""
        self.state = try c.decodeIfPresent(String.self, forKey: .state) ?? "unknown"
        self.latencyMs = try c.decodeIfPresent(Int64.self, forKey: .latencyMs)
        self.statusCode = try c.decodeIfPresent(Int.self, forKey: .statusCode)
        self.url = try c.decodeIfPresent(String.self, forKey: .url) ?? ""
    }
}

public struct ControlModeSnapshot: Sendable, Equatable, Codable {
    public let mode: String
    public let outbound: String
    public let outboundDisplayName: String?

    public var outboundDisplayTitle: String {
        let trimmed = outboundDisplayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        return trimmed.isEmpty ? outbound : trimmed
    }

    enum CodingKeys: String, CodingKey {
        case mode, outbound
        case outboundDisplayName = "outbound_display_name"
    }

    public init(mode: String = "rule", outbound: String = "", outboundDisplayName: String? = nil) {
        self.mode = mode
        self.outbound = outbound
        self.outboundDisplayName = outboundDisplayName
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.mode = try c.decodeIfPresent(String.self, forKey: .mode) ?? "rule"
        self.outbound = try c.decodeIfPresent(String.self, forKey: .outbound) ?? ""
        self.outboundDisplayName = try c.decodeIfPresent(String.self, forKey: .outboundDisplayName)
    }
}

public struct StatusSnapshot: Sendable, Equatable, Codable {
    public let instance: String
    public let state: String
    public let workers: Int
    public let listeners: Int
    public let controlGeneration: UInt64
    public let activeSessions: UInt64
    public let uploadBytesTotal: UInt64
    public let downloadBytesTotal: UInt64
    public let restartRequired: Bool
    public let restartReasons: [String]
    public let components: RuntimeComponentsSnapshot

    public var hasDegradedComponents: Bool { !components.allHealthy }
    public var needsRuntimeAttention: Bool { restartRequired || hasDegradedComponents }

    enum CodingKeys: String, CodingKey {
        case instance, state, workers, listeners, components
        case controlGeneration = "control_generation"
        case activeSessions = "active_sessions"
        case uploadBytesTotal = "upload_bytes_total"
        case downloadBytesTotal = "download_bytes_total"
        case restartRequired = "restart_required"
        case restartReasons = "restart_reasons"
    }

    public init(
        instance: String = "",
        state: String = "running",
        workers: Int = 1,
        listeners: Int = 0,
        controlGeneration: UInt64 = 0,
        activeSessions: UInt64 = 0,
        uploadBytesTotal: UInt64 = 0,
        downloadBytesTotal: UInt64 = 0,
        restartRequired: Bool = false,
        restartReasons: [String] = [],
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot()
    ) {
        self.instance = instance
        self.state = state
        self.workers = workers
        self.listeners = listeners
        self.controlGeneration = controlGeneration
        self.activeSessions = activeSessions
        self.uploadBytesTotal = uploadBytesTotal
        self.downloadBytesTotal = downloadBytesTotal
        self.restartRequired = restartRequired
        self.restartReasons = restartReasons
        self.components = components
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.instance = try c.decodeIfPresent(String.self, forKey: .instance) ?? ""
        self.state = try c.decodeIfPresent(String.self, forKey: .state) ?? "running"
        self.workers = try c.decodeIfPresent(Int.self, forKey: .workers) ?? 1
        self.listeners = try c.decodeIfPresent(Int.self, forKey: .listeners) ?? 0
        self.controlGeneration = HttpControlClient.decodeFlexibleUInt64(c, key: .controlGeneration)
        self.activeSessions = HttpControlClient.decodeFlexibleUInt64(c, key: .activeSessions)
        self.uploadBytesTotal = HttpControlClient.decodeFlexibleUInt64(c, key: .uploadBytesTotal)
        self.downloadBytesTotal = HttpControlClient.decodeFlexibleUInt64(c, key: .downloadBytesTotal)
        self.restartRequired = try c.decodeIfPresent(Bool.self, forKey: .restartRequired) ?? false
        self.restartReasons = try c.decodeIfPresent([String].self, forKey: .restartReasons) ?? []
        self.components = try c.decodeIfPresent(RuntimeComponentsSnapshot.self, forKey: .components) ?? RuntimeComponentsSnapshot()
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(instance, forKey: .instance)
        try c.encode(state, forKey: .state)
        try c.encode(workers, forKey: .workers)
        try c.encode(listeners, forKey: .listeners)
        try c.encode(controlGeneration, forKey: .controlGeneration)
        try c.encode(activeSessions, forKey: .activeSessions)
        try c.encode(uploadBytesTotal, forKey: .uploadBytesTotal)
        try c.encode(downloadBytesTotal, forKey: .downloadBytesTotal)
        try c.encode(restartRequired, forKey: .restartRequired)
        try c.encode(restartReasons, forKey: .restartReasons)
        try c.encode(components, forKey: .components)
    }
}

public struct ControlEventItem: Sendable, Equatable, Codable, Identifiable {
    public let id: UInt64
    public let event: String
    public let controlGeneration: UInt64
    public let operation: UInt64?

    enum CodingKeys: String, CodingKey {
        case id, event, operation
        case controlGeneration = "control_generation"
    }

    public init(id: UInt64, event: String, controlGeneration: UInt64 = 0, operation: UInt64? = nil) {
        self.id = id
        self.event = event
        self.controlGeneration = controlGeneration
        self.operation = operation
    }
}

public struct ControlEventsSnapshot: Sendable, Equatable, Codable {
    public let instance: String
    public let next: UInt64
    public let latest: UInt64
    public let gap: Bool
    public let events: [ControlEventItem]

    public init(instance: String = "", next: UInt64 = 0, latest: UInt64 = 0, gap: Bool = false, events: [ControlEventItem] = []) {
        self.instance = instance
        self.next = next
        self.latest = latest
        self.gap = gap
        self.events = events
    }
}
