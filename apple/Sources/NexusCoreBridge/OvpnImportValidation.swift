import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

public enum OvpnImportError: Error, LocalizedError, Sendable, Equatable {
    case emptyInput
    case inputTooLarge(Int)
    case invalidUTF8
    case unsupportedDevice(String)
    case missingRemote
    case invalidRemote(String)
    case unsupportedCipher(String)
    case unclosedInlineBlock(String)
    case externalCaUnsupported(String)
    case externalFileUnsupported(directive: String, path: String)
    case missingInlineBlock(String)
    case conflictingTlsWrapMode
    case unsupportedVerifyX509Mode(String)
    case invalidVerifyX509Name(String)
    case invalidDirective(directive: String, detail: String)

    public var errorDescription: String? {
        switch self {
        case .emptyInput: return ".ovpn 配置内容为空"
        case .inputTooLarge(let n): return ".ovpn 配置超过大小上限（\(n) 字节）"
        case .invalidUTF8: return ".ovpn 文件不是有效的 UTF-8 文本"
        case .unsupportedDevice(let dev): return "仅支持 TUN 设备模式，不支持 \(dev)"
        case .missingRemote: return ".ovpn 缺少必需的 remote 服务器地址"
        case .invalidRemote(let line): return "无效的 remote 指令：\(line)"
        case .unsupportedCipher(let c): return "不支持的非 AEAD 加密算法：\(c)"
        case .unclosedInlineBlock(let tag): return "未闭合的内联块：<\(tag)>"
        case .externalCaUnsupported(let path):
            let suffix = path.isEmpty ? "" : "（\(path)）"
            return "不支持外部文件 CA 指令\(suffix)：请将 CA 证书内联为 <ca>...</ca> 块后重试"
        case .externalFileUnsupported(let directive, let path):
            let suffix = path.isEmpty ? "" : "（\(path)）"
            return "不支持外部文件指令 \(directive)\(suffix)：请改为内联 <\(directive)> 块"
        case .missingInlineBlock(let tag):
            return "缺少或为空的内联块：<\(tag)>"
        case .conflictingTlsWrapMode:
            return "冲突的 tls-auth / tls-crypt / tls-crypt-v2 指令"
        case .unsupportedVerifyX509Mode(let mode):
            return "不支持的 verify-x509-name 匹配模式（\(mode)）：仅支持精确主机名/IP 的 name 模式"
        case .invalidVerifyX509Name(let name):
            return "无效的 verify-x509-name 主机名或 IP：\(name)"
        case .invalidDirective(let directive, let detail):
            return "无效的 .ovpn 指令 \(directive)：\(detail)"
        }
    }
}

public struct OvpnImportResult: Sendable, Equatable {
    public let outbound: WorkspaceOutbound
    public let warnings: [String]
    public let remoteCount: Int
    public let hasInlineCa: Bool
    public let hasInlineClientCert: Bool
    public let tlsAuthMode: String

    public init(
        outbound: WorkspaceOutbound,
        warnings: [String] = [],
        remoteCount: Int = 1,
        hasInlineCa: Bool = false,
        hasInlineClientCert: Bool = false,
        tlsAuthMode: String = "none"
    ) {
        self.outbound = outbound
        self.warnings = warnings
        self.remoteCount = remoteCount
        self.hasInlineCa = hasInlineCa
        self.hasInlineClientCert = hasInlineClientCert
        self.tlsAuthMode = tlsAuthMode
    }
}

public extension OvpnImportParser {
    /// Streams a user-selected `.ovpn` file with a hard byte cap BEFORE buffering into memory,
    /// checking task cancellation between streamed read chunks.
    static func readBoundedFile(
        at url: URL,
        maxBytes: Int = OvpnImportParser.maxInputBytes
    ) throws -> String {
        try Task.checkCancellation()
        let limit = max(1, maxBytes)
        #if os(macOS) || os(iOS)
        let accessed = url.startAccessingSecurityScopedResource()
        defer { if accessed { url.stopAccessingSecurityScopedResource() } }
        #endif

        if let values = try? url.resourceValues(forKeys: [.fileSizeKey]),
           let reportedSize = values.fileSize,
           reportedSize > limit {
            throw OvpnImportError.inputTooLarge(reportedSize)
        }

        let handle = try FileHandle(forReadingFrom: url)
        defer { try? handle.close() }

        var buffer = Data()
        buffer.reserveCapacity(min(limit, 64 * 1024))
        let chunkSize = 16 * 1024
        while true {
            try Task.checkCancellation()
            let remaining = limit - buffer.count
            let toRead = min(chunkSize, remaining + 1)
            let chunk = try handle.read(upToCount: toRead) ?? Data()
            if chunk.isEmpty { break }
            if buffer.count + chunk.count > limit {
                throw OvpnImportError.inputTooLarge(buffer.count + chunk.count)
            }
            buffer.append(chunk)
        }
        try Task.checkCancellation()
        guard !buffer.isEmpty else {
            throw OvpnImportError.emptyInput
        }
        guard let text = String(data: buffer, encoding: .utf8) else {
            throw OvpnImportError.invalidUTF8
        }
        return text
    }
}

/// Validation, tokenization, and formatting helpers for `OvpnImportParser`,
/// aligned 1:1 with `src/openvpn/ovpn_parser.cpp` and `src/provider/ovpn_import.cpp`.
internal enum OvpnImportHelpers {
    /// Normalizes a SHA-256 certificate pin to lowercase 64-character hex, matching
    /// `src/provider/detail.cppm::normalize_sha256_pin` plus dash-separated hex pairs:
    /// - optional `sha256:`, `sha256/`, or `sha-256:` prefix (case-insensitive)
    /// - 64-char raw hex
    /// - 95-char `:`-separated or `-`-separated hex pairs (consistent separator)
    /// - 43/44-char canonical Base64 / Base64URL encoding of 32 bytes
    static func normalizeSha256Pin(_ raw: String) -> String? {
        var s = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !s.isEmpty else { return nil }
        let lowerPrefix8 = String(s.prefix(8)).lowercased()
        let lowerPrefix7 = String(s.prefix(7)).lowercased()
        if lowerPrefix8 == "sha-256:" {
            s = String(s.dropFirst(8))
        } else if lowerPrefix7 == "sha256:" || lowerPrefix7 == "sha256/" {
            s = String(s.dropFirst(7))
        }
        let bytes = Array(s.utf8)
        if bytes.count == 64 {
            var out = ""
            out.reserveCapacity(64)
            for b in bytes {
                guard let ch = lowerHexChar(b) else { return nil }
                out.append(ch)
            }
            return out
        }
        if bytes.count == 95 {
            let sep = bytes[2]
            guard sep == 0x3A || sep == 0x2D else { return nil } // ':' or '-'
            var out = ""
            out.reserveCapacity(64)
            for i in 0..<32 {
                guard let hi = lowerHexChar(bytes[i * 3]),
                      let lo = lowerHexChar(bytes[i * 3 + 1])
                else { return nil }
                if i < 31 && bytes[i * 3 + 2] != sep { return nil }
                out.append(hi)
                out.append(lo)
            }
            return out
        }
        if let rawDigest = decodeBase6432(bytes) {
            return rawDigest.map { String(format: "%02x", $0) }.joined()
        }
        return nil
    }

    private static func lowerHexChar(_ b: UInt8) -> Character? {
        if b >= 0x30 && b <= 0x39 { return Character(UnicodeScalar(b)) }
        if b >= 0x61 && b <= 0x66 { return Character(UnicodeScalar(b)) }
        if b >= 0x41 && b <= 0x46 { return Character(UnicodeScalar(b + 0x20)) }
        return nil
    }

    private static func decodeBase6432(_ input: [UInt8]) -> [UInt8]? {
        var slice = input[...]
        if slice.count == 44 {
            guard slice.last == 0x3D else { return nil } // '='
            slice = slice.dropLast()
        } else if slice.count != 43 {
            return nil
        }
        var sawStd = false
        var sawUrl = false
        var out: [UInt8] = []
        out.reserveCapacity(32)
        var acc: UInt32 = 0
        var bits = 0
        for ch in slice {
            let val: UInt32
            if ch >= 0x41 && ch <= 0x5A { val = UInt32(ch - 0x41) }
            else if ch >= 0x61 && ch <= 0x7A { val = UInt32(ch - 0x61 + 26) }
            else if ch >= 0x30 && ch <= 0x39 { val = UInt32(ch - 0x30 + 52) }
            else if ch == 0x2B { val = 62; sawStd = true } // '+'
            else if ch == 0x2F { val = 63; sawStd = true } // '/'
            else if ch == 0x2D { val = 62; sawUrl = true } // '-'
            else if ch == 0x5F { val = 63; sawUrl = true } // '_'
            else { return nil }
            if sawStd && sawUrl { return nil }
            acc = (acc << 6) | val
            bits += 6
            if bits >= 8 {
                bits -= 8
                if out.count >= 32 { return nil }
                out.append(UInt8((acc >> bits) & 0xFF))
            }
        }
        guard out.count == 32, bits == 2, (acc & 0x03) == 0 else { return nil }
        return out
    }

    /// Matches `src/provider/detail.cppm::is_domain_hostname`.
    static func isValidDnsHostname(_ host: String) -> Bool {
        let utf8 = Array(host.utf8)
        guard !utf8.isEmpty, utf8.count <= 253, !isValidIPAddress(host) else { return false }
        var start = 0
        for i in 0...utf8.count {
            if i == utf8.count || utf8[i] == 0x2E { // '.'
                let len = i - start
                if len == 0 || len > 63 || utf8[start] == 0x2D || utf8[i - 1] == 0x2D {
                    return false
                }
                start = i + 1
            } else {
                let c = utf8[i]
                let isLower = (c >= 0x61 && c <= 0x7A)
                let isUpper = (c >= 0x41 && c <= 0x5A)
                let isDigit = (c >= 0x30 && c <= 0x39)
                let isHyphen = (c == 0x2D)
                if !(isLower || isUpper || isDigit || isHyphen) {
                    return false
                }
            }
        }
        return true
    }

    /// Returns `true` iff `host` is a strict IPv4 or IPv6 address literal (without brackets or zone).
    static func isValidIPAddress(_ host: String) -> Bool {
        guard !host.isEmpty, !host.utf8.contains(0) else { return false }
        #if canImport(Darwin) || canImport(Glibc)
        var v4 = in_addr()
        if host.withCString({ inet_pton(AF_INET, $0, &v4) }) == 1 {
            return true
        }
        var v6 = in6_addr()
        if host.withCString({ inet_pton(AF_INET6, $0, &v6) }) == 1 {
            return true
        }
        return false
        #else
        return isPureSwiftIPv4(host) || isPureSwiftIPv6(host)
        #endif
    }

    static func validateVerifyX509Name(tokens: [String], line: String) throws -> String {
        guard tokens.count == 2 || tokens.count == 3 else {
            throw OvpnImportError.invalidVerifyX509Name(line)
        }
        let name = tokens[1]
        guard !name.isEmpty, !name.utf8.contains(0) else {
            throw OvpnImportError.invalidVerifyX509Name(line)
        }
        let mode = tokens.count >= 3 ? tokens[2].lowercased() : "subject"
        guard mode == "name" else {
            throw OvpnImportError.unsupportedVerifyX509Mode(mode)
        }
        guard isValidDnsHostname(name) || isValidIPAddress(name) else {
            throw OvpnImportError.invalidVerifyX509Name(name)
        }
        return name
    }

    static func unbracketIPv6(_ host: String) -> String {
        if host.hasPrefix("[") && host.hasSuffix("]") && host.count > 2 {
            return String(host.dropFirst().dropLast())
        }
        return host
    }

    static func formatRemoteEntry(host: String, port: Int, transport: String?) -> String {
        let formattedHost: String
        if host.hasPrefix("[") && host.hasSuffix("]") {
            formattedHost = host
        } else if host.contains(":") {
            formattedHost = "[\(host)]"
        } else {
            formattedHost = host
        }
        let trSuffix = transport.map { "/\($0)" } ?? ""
        return "\(formattedHost):\(port)\(trSuffix)"
    }

    static func normalizeProto(_ raw: String) -> String? {
        let lower = raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if lower == "udp" || lower == "udp4" || lower == "udp6" { return "udp" }
        if lower == "tcp" || lower == "tcp4" || lower == "tcp6"
            || lower == "tcp-client" || lower == "tcp4-client" || lower == "tcp6-client"
            || lower == "tcp-server" || lower == "tcp4-server" || lower == "tcp6-server" {
            return "tcp"
        }
        return nil
    }

    static func normalizeCipher(_ raw: String) -> String? {
        switch raw.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "aes-256-gcm": return "aes-256-gcm"
        case "aes-128-gcm": return "aes-128-gcm"
        case "chacha20-poly1305": return "chacha20-poly1305"
        default: return nil
        }
    }

    static func tokenize(_ line: String) throws -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character?
        var escape = false
        var hasToken = false
        for ch in line {
            if escape {
                current.append(ch)
                escape = false
                hasToken = true
                continue
            }
            if ch == "\\" && quote != "'" {
                escape = true
                hasToken = true
                continue
            }
            if let q = quote {
                if ch == q {
                    quote = nil
                } else {
                    current.append(ch)
                }
                continue
            }
            if ch == "\"" || ch == "'" {
                quote = ch
                hasToken = true
                continue
            }
            if ch == "#" || ch == ";" {
                break
            }
            if ch.isWhitespace {
                if hasToken {
                    tokens.append(current)
                    current = ""
                    hasToken = false
                }
            } else {
                current.append(ch)
                hasToken = true
            }
        }
        if quote != nil {
            throw OvpnImportError.invalidDirective(directive: "quote", detail: "存在未闭合引号")
        }
        if hasToken {
            tokens.append(current)
        }
        return tokens
    }

    #if !canImport(Darwin) && !canImport(Glibc)
    private static func isPureSwiftIPv4(_ s: String) -> Bool {
        let parts = s.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count == 4 else { return false }
        for part in parts {
            guard !part.isEmpty, part.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let val = Int(part), (0...255).contains(val) else { return false }
        }
        return true
    }

    private static func isPureSwiftIPv6(_ s: String) -> Bool {
        guard s.contains(":"), !s.contains(" ") else { return false }
        return s.allSatisfy { ch in
            ch.isASCII && (ch.isHexDigit || ch == ":" || ch == ".")
        }
    }
    #endif
}
