import Foundation
#if canImport(Darwin)
import Darwin
#endif

public enum ControlSocketError: Error, LocalizedError, Sendable, Equatable {
    case invalidRequest
    case pathTooLong(Int)
    case socketFailed(Int32)
    case connectFailed(Int32)
    case ioFailed(Int32)
    case replyTooLarge
    case serverError(String)
    case invalidReply(String)

    public var errorDescription: String? {
        switch self {
        case .invalidRequest: return "Invalid NEXUS/1 control request"
        case .pathTooLong(let len): return "Unix socket path length \(len) exceeds macOS 104-byte sun_path limit"
        case .socketFailed(let code): return "socket() failed with errno \(code)"
        case .connectFailed(let code): return "connect() failed with errno \(code)"
        case .ioFailed(let code): return "socket I/O failed with errno \(code)"
        case .replyTooLarge: return "Control reply exceeded 64 KiB limit"
        case .serverError(let detail): return detail.isEmpty ? "Control server returned NEXUS/1 ERROR" : "Control error: \(detail)"
        case .invalidReply(let header): return "Unexpected NEXUS/1 control reply: \(header)"
        }
    }
}

/// Pure POSIX AF_UNIX client speaking Nexus's NEXUS/1 NUL-delimited control protocol.
public struct ControlSocketClient: Sendable {
    /// macOS sockaddr_un.sun_path is 104 bytes (shorter than Linux's 108 bytes).
    public static let maxUnixPathBytes = 104
    public static let maxRequestBytes = 1024
    public static let maxReplyBytes = 65_536

    public let socketPath: String
    public let timeoutSeconds: Int

    public init(socketPath: String, timeoutSeconds: Int = 2) {
        self.socketPath = socketPath
        self.timeoutSeconds = max(1, timeoutSeconds)
    }

    public static func buildFrame(_ tokens: [String]) throws -> Data {
        guard !tokens.isEmpty else { throw ControlSocketError.invalidRequest }
        for token in tokens {
            if token.isEmpty || token.utf8.contains(0) {
                throw ControlSocketError.invalidRequest
            }
        }
        let wire = "NEXUS/1 " + tokens.joined(separator: "\0")
        let data = Data(wire.utf8)
        guard data.count <= maxRequestBytes else { throw ControlSocketError.invalidRequest }
        return data
    }

    public static func validateSocketPath(_ path: String) throws {
        let count = path.utf8.count
        guard path.hasPrefix("/"), count > 1, !path.hasSuffix("/"), !path.utf8.contains(0) else {
            throw ControlSocketError.invalidRequest
        }
        guard count < maxUnixPathBytes else {
            throw ControlSocketError.pathTooLong(count)
        }
    }

    /// Validates that a `NEXUS/1` wire reply begins with `NEXUS/1 OK` and returns its body.
    /// Rejects `NEXUS/1 ERROR` and malformed headers by throwing `ControlSocketError`.
    public static func parseOKReply(_ raw: String) throws -> String {
        let normalized = raw.replacingOccurrences(of: "\r\n", with: "\n")
        let header: String
        let body: String
        if let nl = normalized.firstIndex(of: "\n") {
            header = String(normalized[..<nl])
            body = String(normalized[normalized.index(after: nl)...])
        } else {
            header = normalized
            body = ""
        }
        if header == "NEXUS/1 OK" {
            return body
        }
        if header == "NEXUS/1 ERROR" {
            throw ControlSocketError.serverError(body.trimmingCharacters(in: .whitespacesAndNewlines))
        }
        throw ControlSocketError.invalidReply(header)
    }

    public static func isOKReply(_ raw: String) -> Bool {
        (try? parseOKReply(raw)) != nil
    }

    public func request(_ tokens: [String]) throws -> String {
        try Self.validateSocketPath(socketPath)
        let frame = try Self.buildFrame(tokens)

        #if canImport(Darwin)
        let fd = Darwin.socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { throw ControlSocketError.socketFailed(errno) }
        defer { Darwin.close(fd) }

        var noSigPipe: Int32 = 1
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &noSigPipe, socklen_t(MemoryLayout<Int32>.size))

        var tv = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = Darwin.setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(socketPath.utf8)
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for (idx, b) in pathBytes.enumerated() {
                raw[idx] = b
            }
        }
        let addrLen = socklen_t(MemoryLayout<sockaddr_un>.offset(of: \.sun_path)! + pathBytes.count + 1)
        let rc = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                Darwin.connect(fd, sa, addrLen)
            }
        }
        guard rc == 0 else { throw ControlSocketError.connectFailed(errno) }

        var peerUid: uid_t = 0
        var peerGid: gid_t = 0
        guard Darwin.getpeereid(fd, &peerUid, &peerGid) == 0,
              peerUid == Darwin.geteuid() || peerUid == 0 else {
            throw ControlSocketError.connectFailed(EPERM)
        }

        try frame.withUnsafeBytes { raw in
            var sent = 0
            while sent < raw.count {
                let n = Darwin.send(fd, raw.baseAddress!.advanced(by: sent), raw.count - sent, 0)
                if n < 0 {
                    if errno == EINTR { continue }
                    throw ControlSocketError.ioFailed(errno)
                }
                guard n > 0 else { throw ControlSocketError.ioFailed(errno) }
                sent += n
            }
        }
        _ = Darwin.shutdown(fd, SHUT_WR)

        var out = Data()
        var buf = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = Darwin.recv(fd, &buf, buf.count, 0)
            if n == 0 { break }
            if n < 0 {
                if errno == EINTR { continue }
                throw ControlSocketError.ioFailed(errno)
            }
            if out.count + n > Self.maxReplyBytes { throw ControlSocketError.replyTooLarge }
            out.append(contentsOf: buf[0..<n])
        }
        return String(decoding: out, as: UTF8.self)
        #else
        throw ControlSocketError.socketFailed(ENOTSUP)
        #endif
    }

    public func status() throws -> String { try request(["status"]) }
    public func reload() throws -> String { try request(["reload"]) }
    public func setLogLevel(_ level: String, domain: String = "global") throws -> String {
        let targetDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        return try Self.parseOKReply(try request(["log-level", targetDomain.isEmpty ? "global" : targetDomain, level]))
    }
    public func selectOutbound(group: String, member: String) throws -> String {
        try Self.parseOKReply(try request(["select", group, member]))
    }
    public func resetGroupAuto(group: String) throws -> String {
        try Self.parseOKReply(try request(["select", group, "--auto"]))
    }
    public func notifyNetworkChange(generation: UInt64) throws -> String {
        try Self.parseOKReply(try request(["network-change", String(generation)]))
    }
}

/// Dedicated actor serializing blocking AF_UNIX control I/O off the MainActor
/// without requiring unstructured Task.detached calls from SwiftUI views.
/// Checks `Task.isCancelled` inside the actor BEFORE sending any queued request.
public actor ControlSocketSession {
    public typealias RequestTransport = @Sendable ([String]) throws -> String
    private let transport: RequestTransport

    public init(socketPath: String, timeoutSeconds: Int = 2) {
        let client = ControlSocketClient(socketPath: socketPath, timeoutSeconds: timeoutSeconds)
        self.transport = { tokens in try client.request(tokens) }
    }

    public init(transport: @escaping RequestTransport) {
        self.transport = transport
    }

    public func status() throws -> String {
        try Task.checkCancellation()
        return try transport(["status"])
    }

    public func reload() throws -> String {
        try Task.checkCancellation()
        return try transport(["reload"])
    }

    public func setLogLevel(_ level: String, domain: String = "global") throws -> String {
        try Task.checkCancellation()
        let targetDomain = domain.trimmingCharacters(in: .whitespacesAndNewlines)
        return try ControlSocketClient.parseOKReply(try transport(["log-level", targetDomain.isEmpty ? "global" : targetDomain, level]))
    }

    public func selectOutbound(group: String, member: String) throws -> String {
        try Task.checkCancellation()
        return try ControlSocketClient.parseOKReply(try transport(["select", group, member]))
    }

    public func resetGroupAuto(group: String) throws -> String {
        try Task.checkCancellation()
        return try ControlSocketClient.parseOKReply(try transport(["select", group, "--auto"]))
    }

    public func notifyNetworkChange(generation: UInt64) throws -> String {
        try Task.checkCancellation()
        return try ControlSocketClient.parseOKReply(try transport(["network-change", String(generation)]))
    }
}
