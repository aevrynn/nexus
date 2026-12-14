import Foundation

/// Extended Control API endpoints (`/v1/rules`, `/v1/dns/query`, `/v1/cache/fakeip/flush`,
/// `/v1/outbounds/{tag}/probe`, `/v1/mode`, `/v1/health`, `/v1/reload`, `/v1/events`) and WebSocket streaming.
extension HttpControlClient {
    public func fetchRules() async throws -> [RuleMetric] {
        try Self.decodeRules(try await send(method: "GET", path: "/v1/rules"))
    }

    public func queryDns(name: String, type: String = "A", server: String? = nil) async throws -> DnsQueryResponse {
        var items = [
            "name=\(Self.encodeQueryValue(name.trimmingCharacters(in: .whitespacesAndNewlines)))",
            "type=\(Self.encodeQueryValue(type.trimmingCharacters(in: .whitespacesAndNewlines).uppercased()))",
        ]
        if let server {
            let trimmed = server.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmed.isEmpty { items.append("server=\(Self.encodeQueryValue(trimmed))") }
        }
        let data = try await send(method: "GET", path: "/v1/dns/query?\(items.joined(separator: "&"))", useLongTimeout: true, timeoutOverride: 15.0)
        return try Self.decodeDnsQuery(data)
    }

    @discardableResult
    public func flushFakeIpCache() async throws -> FakeIpFlushResult {
        try Self.decodeFakeIpFlush(try await send(method: "POST", path: "/v1/cache/fakeip/flush", body: Data("{}".utf8)))
    }

    public func clearCache(scope: String) async throws {
        let trimmed = scope.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let effective = trimmed.isEmpty ? "all" : trimmed
        let body = try JSONEncoder().encode(["target": effective])
        _ = try await send(method: "POST", path: "/v1/state/clear-cache?scope=\(Self.encodeQueryValue(effective))", body: body)
    }

    public func probeOutbound(
        tag: String,
        url: String? = nil,
        timeoutMs: UInt32? = nil,
        mode: String? = nil
    ) async throws -> OutboundProbeResult {
        struct ProbePayload: Encodable {
            let url: String?
            let timeoutMs: UInt32?
            let mode: String?
            enum CodingKeys: String, CodingKey {
                case url, mode
                case timeoutMs = "timeout_ms"
            }
        }
        let body = try JSONEncoder().encode(ProbePayload(url: url, timeoutMs: timeoutMs, mode: mode))
        let waitSec = max(12.0, Double(timeoutMs ?? 5000) / 1000.0 + 5.0)
        let data = try await send(
            method: "POST",
            path: "/v1/outbounds/\(Self.encodePathSegment(tag))/probe",
            body: body,
            useLongTimeout: true,
            timeoutOverride: waitSec
        )
        return try Self.decodeOutboundProbe(data)
    }

    public func setLogLevel(domain: String, level: String) async throws {
        try await setLogLevel(level, domain: domain)
    }

    public func fetchMode() async throws -> ControlModeSnapshot {
        try Self.decodeMode(try await send(method: "GET", path: "/v1/mode"))
    }

    @discardableResult
    public func setMode(_ mode: String, outbound: String? = nil) async throws -> ControlModeSnapshot {
        var payload = ["mode": mode]
        if let outbound, !outbound.isEmpty { payload["outbound"] = outbound }
        let body = try JSONEncoder().encode(payload)
        return try Self.decodeMode(try await send(method: "PUT", path: "/v1/mode", body: body))
    }

    public func statusSnapshot() async throws -> StatusSnapshot {
        try Self.decodeStatus(try await send(method: "GET", path: "/v1/status"))
    }

    public func healthSnapshot() async throws -> HealthSnapshot {
        let (code, data) = try await sendRaw(method: "GET", path: "/v1/health")
        guard code == 200 || code == 503 else {
            throw HttpControlError.httpStatus(code, String(decoding: data, as: UTF8.self))
        }
        return try Self.decodeHealth(data)
    }

    @discardableResult
    public func reloadDetailed() async throws -> ReloadOperationResult {
        let (code, data) = try await sendRaw(method: "POST", path: "/v1/reload", body: Data("{}".utf8))
        guard code == 200 || code == 202 || code == 409 else {
            throw HttpControlError.httpStatus(code, String(decoding: data, as: UTF8.self))
        }
        return try Self.decodeReload(data)
    }

    public func fetchOperation(id: UInt64) async throws -> ReloadOperationResult {
        let (code, data) = try await sendRaw(method: "GET", path: "/v1/operations/\(id)")
        guard code == 200 || code == 202 || code == 409 else {
            throw HttpControlError.httpStatus(code, String(decoding: data, as: UTF8.self))
        }
        return try Self.decodeReload(data)
    }

    public func fetchEndpoints() async throws -> [EndpointStatusSnapshot] {
        try Self.decodeEndpoints(try await send(method: "GET", path: "/v1/endpoints"))
    }

    public func fetchEvents(cursor: UInt64 = 0) async throws -> ControlEventsSnapshot {
        try Self.decodeEvents(try await send(method: "GET", path: "/v1/events?cursor=\(cursor)"))
    }

    public static func decodeRules(_ data: Data) throws -> [RuleMetric] {
        struct Envelope: Codable { let rules: [RuleMetric] }
        return try JSONDecoder().decode(Envelope.self, from: data).rules
    }

    public static func decodeDnsQuery(_ data: Data) throws -> DnsQueryResponse {
        try JSONDecoder().decode(DnsQueryResponse.self, from: data)
    }

    public static func decodeFakeIpFlush(_ data: Data) throws -> FakeIpFlushResult {
        try JSONDecoder().decode(FakeIpFlushResult.self, from: data)
    }

    public static func decodeOutboundProbe(_ data: Data) throws -> OutboundProbeResult {
        try JSONDecoder().decode(OutboundProbeResult.self, from: data)
    }

    public static func decodeMode(_ data: Data) throws -> ControlModeSnapshot {
        try JSONDecoder().decode(ControlModeSnapshot.self, from: data)
    }

    public static func decodeStatus(_ data: Data) throws -> StatusSnapshot {
        try JSONDecoder().decode(StatusSnapshot.self, from: data)
    }

    public static func decodeHealth(_ data: Data) throws -> HealthSnapshot {
        try JSONDecoder().decode(HealthSnapshot.self, from: data)
    }

    public static func decodeReload(_ data: Data) throws -> ReloadOperationResult {
        try JSONDecoder().decode(ReloadOperationResult.self, from: data)
    }

    public static func decodeEvents(_ data: Data) throws -> ControlEventsSnapshot {
        try JSONDecoder().decode(ControlEventsSnapshot.self, from: data)
    }

    public static func decodeEndpoints(_ data: Data) throws -> [EndpointStatusSnapshot] {
        struct Envelope: Codable { let endpoints: [EndpointStatusSnapshot]? }
        return try JSONDecoder().decode(Envelope.self, from: data).endpoints ?? []
    }
}
