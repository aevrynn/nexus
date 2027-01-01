import Foundation

public enum OutboundScheme: String, Sendable {
    case vless
    case trojan
    case anytls
    case hysteria2
    case tuic
    case snell
    case shadowsocks
    case ssh
    case naive
    case httpConnect = "http-connect"
}

public struct ParsedOutbound: Sendable, Equatable {
    public let scheme: OutboundScheme
    public let tag: String
    public let host: String
    public let port: UInt16
    public let secret: String
    public let username: String
    public let method: String
    public let sni: String
    public let fingerprint: String
    public let certificateSha256: String
    public let flow: String
    public let realityPublicKey: String
    public let realityShortId: String
    public let transport: String
    public let path: String
    public let hostHeader: String
    public let xhttpMode: String
    public let snellVersion: Int
    public let snellMode: String
    public let obfs: String
    public let obfsHost: String
    public let congestionControl: String
    public let udpRelayMode: String
    public let privateKeyFile: String
    public let protocolName: String
    public let httpVersion: String
    public let padding: Bool
    public let udp: Bool
    public let tlsEnabled: Bool
    public let obfsPassword: String
    public let hy2Ports: String
    public let hy2HopIntervalMs: Int
    public let hy2UpMbps: Int
    public let hy2DownMbps: Int
    public let vlessEncryption: String
    public let realityMldsa65Verify: String

    /// Converts a parsed share URI into a canonical `WorkspaceOutbound`.
    public func toWorkspaceOutbound(id: String, sortOrder: Int = 0) -> WorkspaceOutbound {
        let displayName = tag.isEmpty ? "\(host):\(port)" : tag
        var extra = WorkspaceNodeExtraConfig()
        if scheme == .snell {
            extra.snellVersion = (snellVersion == 6) ? 6 : 4
            extra.snellMode = snellMode.isEmpty ? "default" : snellMode
            extra.snellObfs = obfs
            extra.snellObfsHost = obfsHost
        } else if scheme == .hysteria2 {
            extra.hy2Ports = hy2Ports
            extra.hy2HopIntervalMs = hy2HopIntervalMs
            extra.hy2UpMbps = hy2UpMbps
            extra.hy2DownMbps = hy2DownMbps
            extra.hy2SalamanderPassword = obfsPassword
        } else if scheme == .tuic {
            extra.tuicCongestionControl = congestionControl
            extra.tuicUdpOverStream = udpRelayMode.lowercased() == "quic" ? false : (udpRelayMode.lowercased() == "stream")
        } else if scheme == .naive {
            extra.naiveProtocol = protocolName
        } else if scheme == .ssh, !certificateSha256.isEmpty {
            extra.sshHostKeySha256 = [certificateSha256]
        }
        let certPins = (scheme == .ssh || certificateSha256.isEmpty) ? [] : [certificateSha256]
        let node = WorkspaceNodeConfig(
            protocolName: scheme.rawValue,
            server: host,
            port: Int(port),
            username: username,
            password: secret,
            method: method,
            flow: flow,
            encryption: vlessEncryption,
            tls: WorkspaceTlsConfig(
                enabled: tlsEnabled,
                sni: tlsEnabled ? sni : "",
                fingerprint: tlsEnabled ? fingerprint : "",
                certSha256: tlsEnabled ? certPins : [],
                realityPublicKey: tlsEnabled ? realityPublicKey : "",
                realityShortId: tlsEnabled ? realityShortId : "",
                realityMldsa65Verify: tlsEnabled ? realityMldsa65Verify : ""
            ),
            transport: WorkspaceTransportConfig(
                type: transport,
                host: transport == "grpc" ? "" : hostHeader,
                path: transport == "grpc" ? "" : path,
                serviceName: transport == "grpc" ? path : "",
                authority: transport == "grpc" ? hostHeader : "",
                xhttpMode: xhttpMode
            ),
            extra: extra
        )
        return WorkspaceOutbound(
            id: id,
            name: displayName,
            kind: .protocol,
            node: node,
            sortOrder: sortOrder
        )
    }
}

public enum ShareLinkError: Error, LocalizedError, Sendable {
    case missingScheme
    case unsupportedScheme(String)
    case unsupportedVersion(String)
    case unsupportedGRPCMode
    case invalidGRPCService
    case invalidAuthority
    case invalidCredential

    public var errorDescription: String? {
        switch self {
        case .missingScheme: "Missing URI scheme"
        case .unsupportedScheme: "Unsupported URI scheme"
        case .unsupportedVersion: "Unsupported protocol version or cipher"
        case .unsupportedGRPCMode: "Only gRPC gun mode is supported"
        case .invalidGRPCService: "Unsupported or conflicting gRPC service name or path"
        case .invalidAuthority: "Invalid userinfo@host:port"
        case .invalidCredential: "Invalid or empty credential"
        }
    }
}

/// Parses standard proxy share URIs (vless://, trojan://, anytls://, hy2://, tuic://, snell://, ss://, ssh://)
/// and converts them into canonical Layer 1 `WorkspaceOutbound` models.
public enum ShareLinkParser {
    private static let multiModeKeys: Set<String> = ["multimode", "multi-mode", "multi_mode"]
    private static let serviceKeys: Set<String> = ["servicename", "service-name", "service_name", "path"]
    private static let asciiWhitespace = CharacterSet(charactersIn: " \t\r\n\u{c}\u{b}")

    public static func parse(_ rawURI: String) throws -> ParsedOutbound {
        let trimmed = rawURI.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let sep = trimmed.range(of: "://") else { throw ShareLinkError.missingScheme }
        let schemeStr = String(trimmed[..<sep.lowerBound]).lowercased()
        let scheme: OutboundScheme
        var naiveProto = ""
        switch schemeStr {
        case "vless": scheme = .vless
        case "trojan": scheme = .trojan
        case "anytls": scheme = .anytls
        case "hy2", "hysteria2": scheme = .hysteria2
        case "tuic": scheme = .tuic
        case "snell": scheme = .snell
        case "ss": scheme = .shadowsocks
        case "ssh": scheme = .ssh
        case "naive+https", "naive+h2":
            scheme = .naive
            naiveProto = "h2"
        case "naive+quic", "naive+h3":
            scheme = .naive
            naiveProto = "h3"
        case "https":
            scheme = .httpConnect
        default: throw ShareLinkError.unsupportedScheme(schemeStr)
        }

        var rest = String(trimmed[sep.upperBound...])
        var fragment = ""
        if let hash = rest.firstIndex(of: "#") {
            fragment = String(rest[rest.index(after: hash)...]).removingPercentEncoding ?? ""
            rest = String(rest[..<hash])
        }
        var query: [String: String] = [:]
        var grpcFields: [(String, String)] = []
        var isGRPC = false
        if let q = rest.firstIndex(of: "?") {
            let queryStr = String(rest[rest.index(after: q)...])
            rest = String(rest[..<q])
            for pair in queryStr.split(separator: "&") {
                let eq = pair.firstIndex(of: "=") ?? pair.endIndex
                let rawKey = String(pair[..<eq])
                let key = (rawKey.removingPercentEncoding ?? rawKey).lowercased()
                if eq == pair.endIndex {
                    if multiModeKeys.contains(key) { grpcFields.append((key, "")) }
                    continue
                }
                let rawValue = String(pair[pair.index(after: eq)...])
                let value = rawValue.removingPercentEncoding
                query[key] = value ?? ""
                if key == "type" {
                    let type = (value ?? rawValue).trimmingCharacters(in: asciiWhitespace)
                    if !type.isEmpty { isGRPC = type.lowercased() == "grpc" }
                } else if key == "mode" || multiModeKeys.contains(key) || serviceKeys.contains(key) {
                    grpcFields.append((key, value ?? rawValue))
                }
            }
        }

        let userinfo: String
        let host: String
        let port: UInt16
        var authorityHy2Ports = ""
        if let at = rest.lastIndex(of: "@") {
            let rawUser = String(rest[..<at])
            userinfo = rawUser.removingPercentEncoding ?? rawUser
            var hpSlice = rest[rest.index(after: at)...]
            if let slash = hpSlice.firstIndex(of: "/") { hpSlice = hpSlice[..<slash] }
            if scheme == .hysteria2, let parsedHy2 = parseHy2Authority(String(hpSlice)) {
                host = parsedHy2.host
                port = parsedHy2.port
                authorityHy2Ports = parsedHy2.ports
            } else {
                (host, port) = try splitHostPort(String(hpSlice))
            }
        } else if scheme == .httpConnect {
            userinfo = ""
            var hpSlice = rest[...]
            if let slash = hpSlice.firstIndex(of: "/") { hpSlice = hpSlice[..<slash] }
            (host, port) = try splitHostPort(String(hpSlice))
        } else {
            throw ShareLinkError.invalidAuthority
        }
        let tag = sanitizeTag(fragment, fallback: "\(schemeStr)-\(host)")

        if scheme == .shadowsocks {
            let decoded: String
            if userinfo.contains(":") {
                decoded = userinfo
            } else {
                var b64 = userinfo.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
                let rem = b64.count % 4
                if rem != 0 { b64 += String(repeating: "=", count: 4 - rem) }
                guard let data = Data(base64Encoded: b64), let s = String(data: data, encoding: .utf8) else {
                    throw ShareLinkError.invalidCredential
                }
                decoded = s
            }
            guard let colon = decoded.firstIndex(of: ":"),
                  colon > decoded.startIndex,
                  decoded.index(after: colon) < decoded.endIndex
            else { throw ShareLinkError.invalidCredential }
            let method = String(decoded[..<colon]).trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            guard WorkspaceNodeProtocol.supportedSs2022Methods.contains(method) else {
                throw ShareLinkError.unsupportedVersion(method)
            }
            return ParsedOutbound(
                scheme: scheme, tag: tag, host: host, port: port,
                secret: String(decoded[decoded.index(after: colon)...]), username: "",
                method: method, sni: "", fingerprint: "", certificateSha256: "",
                flow: "", realityPublicKey: "", realityShortId: "",
                transport: "", path: "", hostHeader: "", xhttpMode: "",
                snellVersion: 0, snellMode: "", obfs: "", obfsHost: "", congestionControl: "", udpRelayMode: "",
                privateKeyFile: "", protocolName: "", httpVersion: "", padding: false, udp: false,
                tlsEnabled: false, obfsPassword: "", hy2Ports: "", hy2HopIntervalMs: 0,
                hy2UpMbps: 0, hy2DownMbps: 0, vlessEncryption: "", realityMldsa65Verify: ""
            )
        }

        if scheme != .httpConnect { guard !userinfo.isEmpty else { throw ShareLinkError.invalidCredential } }
        var username = ""
        var secret = userinfo
        if scheme == .tuic || scheme == .naive, let colon = userinfo.firstIndex(of: ":") {
            username = String(userinfo[..<colon])
            secret = String(userinfo[userinfo.index(after: colon)...])
            guard !username.isEmpty, !secret.isEmpty else { throw ShareLinkError.invalidCredential }
        } else if scheme == .tuic || scheme == .naive {
            throw ShareLinkError.invalidCredential
        } else if scheme == .ssh || scheme == .httpConnect {
            if !userinfo.isEmpty {
                if let colon = userinfo.firstIndex(of: ":") {
                    username = String(userinfo[..<colon])
                    secret = String(userinfo[userinfo.index(after: colon)...])
                } else {
                    username = userinfo
                    secret = ""
                }
                if scheme == .ssh { guard !username.isEmpty else { throw ShareLinkError.invalidCredential } }
            }
        }
        let rawTransport = isGRPC ? "grpc" : (query["type"] ?? "").lowercased()
        let transport: String = switch rawTransport {
        case "ws", "websocket": "websocket"
        case "httpupgrade": "httpupgrade"
        case "grpc": "grpc"
        case "xhttp", "splithttp": "xhttp"
        default: rawTransport
        }
        let path: String
        if isGRPC {
            path = try grpcService(grpcFields)
        } else {
            path = query["path"] ?? query["servicename"] ?? query["service-name"] ?? ""
        }
        let certPin = query["host-key-sha256"] ?? query["host_key_sha256"]
            ?? query["certificate-sha256"] ?? query["certificate_sha256"]
            ?? query["pinsha256"] ?? query["pcs"] ?? ""
        let snellVer: Int
        if scheme == .snell {
            let rawVer = (query["version"] ?? query["v"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if rawVer == "6" {
                snellVer = 6
            } else if rawVer == "4" {
                snellVer = 4
            } else {
                throw ShareLinkError.unsupportedVersion(rawVer.isEmpty ? "5" : rawVer)
            }
        } else {
            snellVer = 0
        }
        let privKeyFile = scheme == .ssh
            ? (query["private-key-file"] ?? query["private_key_file"] ?? query["private-key"] ?? query["key"] ?? "")
            : ""
        let cipher = scheme == .ssh ? (query["cipher"] ?? "") : ""
        let padVal = (query["padding"] ?? "1").lowercased()
        let paddingEnabled = scheme == .naive ? !(padVal == "0" || padVal == "false" || padVal == "off") : false
        var httpVer = ""
        var enableUdp = false
        if scheme == .httpConnect {
            let hv = (query["http-version"] ?? query["ver"] ?? "").lowercased()
            if hv == "h3" || hv == "3" || query["h3"] == "1" || query["h3"] == "true" { httpVer = "h3" }
            else if hv == "h2" || hv == "2" || query["h2"] == "1" || query["h2"] == "true" { httpVer = "h2" }
            else if hv == "h1" || hv == "1.1" { httpVer = "h1" }
            else { httpVer = "auto" }
            enableUdp = (query["udp"] == "1" || query["udp"] == "true") && httpVer == "h3"
        }
        let secParam = (query["security"] ?? "").lowercased()
        let tlsFlag = (query["tls"] ?? "").lowercased()
        let isTlsCapable = (scheme != .snell && scheme != .ssh && scheme != .shadowsocks)
        let tlsEnabled: Bool
        if !isTlsCapable {
            tlsEnabled = false
        } else if secParam == "none" {
            tlsEnabled = false
        } else if secParam == "tls" || secParam == "reality" || tlsFlag == "1" || tlsFlag == "true" || tlsFlag == "yes" {
            tlsEnabled = true
        } else {
            tlsEnabled = true
        }
        let resolvedSni: String
        if tlsEnabled {
            resolvedSni = (query["sni"]?.isEmpty == false ? query["sni"]! : (query["peer"]?.isEmpty == false ? query["peer"]! : host))
        } else {
            resolvedSni = ""
        }
        let hy2Ports = scheme == .hysteria2
            ? ((query["mport"]?.isEmpty == false ? query["mport"]! : (query["ports"]?.isEmpty == false ? query["ports"]! : authorityHy2Ports)))
            : ""
        let hy2HopIntervalMs: Int
        if scheme == .hysteria2 {
            if let msStr = query["hop-interval-ms"] ?? query["hop_interval_ms"], let ms = Int(msStr), ms > 0 {
                hy2HopIntervalMs = ms
            } else if let secStr = query["hop-interval"] ?? query["hop_interval"], let sec = Int(secStr), sec > 0 {
                hy2HopIntervalMs = min(sec * 1000, 86_400_000)
            } else {
                hy2HopIntervalMs = 0
            }
        } else {
            hy2HopIntervalMs = 0
        }
        let hy2Up = scheme == .hysteria2 ? (Int(query["upmbps"] ?? query["up"] ?? "") ?? 0) : 0
        let hy2Down = scheme == .hysteria2 ? (Int(query["downmbps"] ?? query["down"] ?? "") ?? 0) : 0
        let rawEnc = (query["encryption"] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let vlessEnc = (scheme == .vless && !rawEnc.isEmpty && rawEnc.lowercased() != "none") ? rawEnc : ""
        let pqv = query["pqv"] ?? query["mldsa65verify"] ?? query["mldsa65-verify"] ?? ""
        return ParsedOutbound(
            scheme: scheme, tag: tag, host: host, port: port,
            secret: secret, username: username, method: cipher,
            sni: resolvedSni,
            fingerprint: query["fp"] ?? "",
            certificateSha256: certPin,
            flow: query["flow"] ?? "",
            realityPublicKey: query["pbk"] ?? "",
            realityShortId: query["sid"] ?? "",
            transport: transport,
            path: path,
            hostHeader: query["host"] ?? query["authority"] ?? "",
            xhttpMode: scheme == .snell || isGRPC ? "" : (query["mode"] ?? ""),
            snellVersion: scheme == .snell ? snellVer : 0,
            snellMode: scheme == .snell ? (query["mode"] ?? "") : "",
            obfs: query["obfs-mode"] ?? query["obfs"] ?? "",
            obfsHost: query["obfs-host"] ?? query["obfs_host"] ?? "",
            congestionControl: query["congestion_control"] ?? query["cc"] ?? "",
            udpRelayMode: query["udp_relay_mode"] ?? "",
            privateKeyFile: privKeyFile,
            protocolName: naiveProto,
            httpVersion: httpVer,
            padding: paddingEnabled,
            udp: enableUdp,
            tlsEnabled: tlsEnabled,
            obfsPassword: query["obfs-password"] ?? "",
            hy2Ports: hy2Ports,
            hy2HopIntervalMs: hy2HopIntervalMs,
            hy2UpMbps: max(0, hy2Up),
            hy2DownMbps: max(0, hy2Down),
            vlessEncryption: vlessEnc,
            realityMldsa65Verify: pqv
        )
    }

    private static func grpcService(_ fields: [(String, String)]) throws -> String {
        var service: String?
        for (key, value) in fields {
            if multiModeKeys.contains(key) {
                guard ["0", "false", "no"].contains(value.lowercased()) else { throw ShareLinkError.unsupportedGRPCMode }
            } else if key == "mode" {
                guard value.isEmpty || value.lowercased() == "gun" else { throw ShareLinkError.unsupportedGRPCMode }
            } else if !value.isEmpty {
                var name = value
                if name.hasPrefix("/") {
                    let path = name.dropFirst()
                    guard path.hasSuffix("/Tun") else { throw ShareLinkError.invalidGRPCService }
                    name = String(path.dropLast(4))
                }
                guard name.utf8.count <= 255, name.allSatisfy({ ch in
                    ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "_" || ch == ".")
                }), service == nil || service == name else { throw ShareLinkError.invalidGRPCService }
                service = name
            }
        }
        return service ?? ""
    }

    private static func parseHy2Authority(_ hp: String) -> (host: String, port: UInt16, ports: String)? {
        let rbr = hp.lastIndex(of: "]")
        guard let colon = hp.lastIndex(of: ":"), rbr == nil || colon > rbr! else {
            let trimmed = (hp.hasPrefix("[") && hp.hasSuffix("]") && hp.count > 2)
                ? String(hp.dropFirst().dropLast()) : hp
            guard !trimmed.isEmpty else { return nil }
            return (trimmed, 443, "")
        }
        let portPart = String(hp[hp.index(after: colon)...])
        guard portPart.contains("-") || portPart.contains(",") else { return nil }
        var hostPart = String(hp[..<colon])
        if hostPart.hasPrefix("[") && hostPart.hasSuffix("]") && hostPart.count > 2 {
            hostPart = String(hostPart.dropFirst().dropLast())
        }
        let firstTok = portPart.split(whereSeparator: { $0 == "-" || $0 == "," }).first.map(String.init) ?? ""
        guard !hostPart.isEmpty, let firstPort = UInt16(firstTok), firstPort > 0 else { return nil }
        return (hostPart, firstPort, portPart)
    }

    private static func splitHostPort(_ hp: String) throws -> (String, UInt16) {
        let host: String
        let portStr: String
        if hp.hasPrefix("[") {
            guard let end = hp.firstIndex(of: "]"),
                  hp.index(after: end) < hp.endIndex,
                  hp[hp.index(after: end)] == ":"
            else { throw ShareLinkError.invalidAuthority }
            host = String(hp[hp.index(after: hp.startIndex)..<end])
            portStr = String(hp[hp.index(end, offsetBy: 2)...])
        } else {
            guard let colon = hp.lastIndex(of: ":") else { throw ShareLinkError.invalidAuthority }
            host = String(hp[..<colon])
            portStr = String(hp[hp.index(after: colon)...])
        }
        guard !host.isEmpty, let port = UInt16(portStr), port > 0 else {
            throw ShareLinkError.invalidAuthority
        }
        return (host, port)
    }

    private static func sanitizeTag(_ raw: String, fallback: String) -> String {
        let mapped = raw.compactMap { ch -> Character? in
            if ch.isASCII && (ch.isLetter || ch.isNumber || ch == "-" || ch == "_") { return ch }
            if ch == " " || ch == "." || ch == "+" { return "-" }
            return nil
        }
        let cleaned = String(mapped).drop(while: { $0 == "-" }).prefix(48)
        return cleaned.isEmpty ? fallback : String(cleaned)
    }
}
