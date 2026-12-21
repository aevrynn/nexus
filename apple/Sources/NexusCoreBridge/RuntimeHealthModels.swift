import Foundation

public struct ComponentHealthSnapshot: Sendable, Equatable, Codable {
    public let state: String
    public let healthy: Bool
    public let count: Int
    public let detail: String

    enum CodingKeys: String, CodingKey {
        case state, healthy, count, detail
    }

    public init(state: String = "unknown", healthy: Bool = true, count: Int = 0, detail: String = "") {
        self.state = state
        self.healthy = healthy
        self.count = count
        self.detail = detail
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let rawState = try c.decodeIfPresent(String.self, forKey: .state) ?? "unknown"
        let normalizedState = rawState.isEmpty ? "unknown" : rawState
        let lower = normalizedState.lowercased()
        let inferredHealthy = lower != "error" && lower != "failed" && lower != "degraded" && lower != "unavailable" && lower != "down"
        self.state = normalizedState
        self.healthy = try c.decodeIfPresent(Bool.self, forKey: .healthy) ?? inferredHealthy
        self.count = try c.decodeIfPresent(Int.self, forKey: .count) ?? 0
        self.detail = try c.decodeIfPresent(String.self, forKey: .detail) ?? ""
    }
}

public struct RuntimeComponentsSnapshot: Sendable, Equatable, Codable {
    public let listeners: ComponentHealthSnapshot
    public let dns: ComponentHealthSnapshot
    public let tun: ComponentHealthSnapshot
    public let endpoints: ComponentHealthSnapshot

    enum CodingKeys: String, CodingKey {
        case listeners, dns, tun, endpoints
    }

    public init(
        listeners: ComponentHealthSnapshot = ComponentHealthSnapshot(),
        dns: ComponentHealthSnapshot = ComponentHealthSnapshot(),
        tun: ComponentHealthSnapshot = ComponentHealthSnapshot(),
        endpoints: ComponentHealthSnapshot = ComponentHealthSnapshot()
    ) {
        self.listeners = listeners
        self.dns = dns
        self.tun = tun
        self.endpoints = endpoints
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.listeners = try c.decodeIfPresent(ComponentHealthSnapshot.self, forKey: .listeners) ?? ComponentHealthSnapshot()
        self.dns = try c.decodeIfPresent(ComponentHealthSnapshot.self, forKey: .dns) ?? ComponentHealthSnapshot()
        self.tun = try c.decodeIfPresent(ComponentHealthSnapshot.self, forKey: .tun) ?? ComponentHealthSnapshot()
        self.endpoints = try c.decodeIfPresent(ComponentHealthSnapshot.self, forKey: .endpoints) ?? ComponentHealthSnapshot()
    }

    public var allHealthy: Bool {
        listeners.healthy && dns.healthy && tun.healthy && endpoints.healthy
    }

    public var degradedSummaries: [String] {
        var out: [String] = []
        if !listeners.healthy { out.append("入站异常") }
        if !dns.healthy { out.append("DNS 异常") }
        if !tun.healthy { out.append("TUN 异常") }
        if !endpoints.healthy { out.append("端点异常") }
        return out
    }
}

public struct HealthSnapshot: Sendable, Equatable, Codable {
    public let status: String
    public let instance: String
    public let restartRequired: Bool
    public let restartReasons: [String]
    public let components: RuntimeComponentsSnapshot

    enum CodingKeys: String, CodingKey {
        case status, instance, components
        case restartRequired = "restart_required"
        case restartReasons = "restart_reasons"
    }

    public var isHealthy: Bool {
        status.lowercased() == "ok" && components.allHealthy
    }

    public init(
        status: String = "ok",
        instance: String = "",
        restartRequired: Bool = false,
        restartReasons: [String] = [],
        components: RuntimeComponentsSnapshot = RuntimeComponentsSnapshot()
    ) {
        self.status = status
        self.instance = instance
        self.restartRequired = restartRequired
        self.restartReasons = restartReasons
        self.components = components
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.status = try c.decodeIfPresent(String.self, forKey: .status) ?? "ok"
        self.instance = try c.decodeIfPresent(String.self, forKey: .instance) ?? ""
        self.restartRequired = try c.decodeIfPresent(Bool.self, forKey: .restartRequired) ?? false
        self.restartReasons = try c.decodeIfPresent([String].self, forKey: .restartReasons) ?? []
        self.components = try c.decodeIfPresent(RuntimeComponentsSnapshot.self, forKey: .components) ?? RuntimeComponentsSnapshot()
    }
}

public struct ReloadOperationResult: Sendable, Equatable, Codable {
    public let state: String
    public let operationId: UInt64?
    public let restartRequired: Bool
    public let restartReasons: [String]
    public let detail: String
    public let errorCode: String

    private struct NestedError: Decodable {
        let code: String?
        let message: String?
    }

    enum CodingKeys: String, CodingKey {
        case id, state, detail, reason, error
        case operationId = "operation_id"
        case restartRequired = "restart_required"
        case restartReasons = "restart_reasons"
        case errorCode = "error_code"
    }

    public init(
        state: String = "succeeded",
        operationId: UInt64? = nil,
        restartRequired: Bool = false,
        restartReasons: [String] = [],
        detail: String = "",
        errorCode: String = ""
    ) {
        self.state = state
        self.operationId = operationId
        self.restartRequired = restartRequired
        self.restartReasons = restartReasons
        self.detail = detail
        self.errorCode = errorCode
    }

    public var isBusy: Bool {
        errorCode == "reload-busy" || state == "busy"
    }

    public var isPending: Bool {
        state == "pending" || state == "running"
    }

    public var isFailed: Bool {
        state == "failed" || (!restartRequired && !errorCode.isEmpty)
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        let nestedErr = try c.decodeIfPresent(NestedError.self, forKey: .error)
        let errCode = try c.decodeIfPresent(String.self, forKey: .errorCode) ?? nestedErr?.code ?? ""
        let rawState = try c.decodeIfPresent(String.self, forKey: .state) ?? ""
        let normalizedState = rawState == "restart-required" ? "restart_required" : rawState
        let reqFlag = try c.decodeIfPresent(Bool.self, forKey: .restartRequired) ?? false
        let restartReq = reqFlag || normalizedState == "restart_required" || errCode == "reload-unavailable"
        var reasons = try c.decodeIfPresent([String].self, forKey: .restartReasons) ?? []
        if reasons.isEmpty && errCode == "reload-unavailable" { reasons = ["listeners"] }
        if !normalizedState.isEmpty {
            self.state = normalizedState
        } else if restartReq {
            self.state = "restart_required"
        } else if errCode == "reload-busy" {
            self.state = "busy"
        } else if !errCode.isEmpty {
            self.state = "failed"
        } else {
            throw DecodingError.dataCorruptedError(forKey: .state, in: c, debugDescription: "Missing operation state")
        }
        self.operationId = try c.decodeIfPresent(UInt64.self, forKey: .operationId)
            ?? (try c.decodeIfPresent(UInt64.self, forKey: .id))
        self.restartRequired = restartReq
        self.restartReasons = reasons
        let rawDetail = try c.decodeIfPresent(String.self, forKey: .detail)
            ?? (try c.decodeIfPresent(String.self, forKey: .reason))
            ?? ""
        self.detail = rawDetail.isEmpty ? (nestedErr?.message ?? "") : rawDetail
        self.errorCode = errCode
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(state, forKey: .state)
        try c.encodeIfPresent(operationId, forKey: .operationId)
        try c.encode(restartRequired, forKey: .restartRequired)
        try c.encode(restartReasons, forKey: .restartReasons)
        try c.encode(detail, forKey: .detail)
        if !errorCode.isEmpty { try c.encode(errorCode, forKey: .errorCode) }
    }

    public static func parseWire(_ raw: String) -> ReloadOperationResult {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let body = trimmed.hasPrefix("NEXUS/1 OK\n")
            ? String(trimmed.dropFirst("NEXUS/1 OK\n".count))
            : (trimmed.hasPrefix("NEXUS/1 ERROR\n") ? String(trimmed.dropFirst("NEXUS/1 ERROR\n".count)) : trimmed)
        let firstLine = body.split(separator: "\n", maxSplits: 1).first.map(String.init) ?? ""
        var kv: [String: String] = [:]
        for tok in firstLine.split(separator: " ") {
            if let eq = tok.firstIndex(of: "=") {
                kv[String(tok[..<eq])] = String(tok[tok.index(after: eq)...])
            }
        }
        let rawState = kv["state"] ?? ""
        let normalizedState = rawState == "restart-required" ? "restart_required" : rawState
        let unavailable = body == "reload-unavailable"
        let restartReq = kv["restart-required"] == "1" || normalizedState == "restart_required" || unavailable
        var reasons = (kv["restart-reasons"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
            .filter { !$0.isEmpty }
        if reasons.isEmpty && unavailable { reasons = ["listeners"] }
        return ReloadOperationResult(
            state: normalizedState.isEmpty ? (restartReq ? "restart_required" : "succeeded") : normalizedState,
            operationId: kv["id"].flatMap(UInt64.init),
            restartRequired: restartReq,
            restartReasons: reasons,
            detail: body,
            errorCode: unavailable ? "reload-unavailable" : ""
        )
    }
}
