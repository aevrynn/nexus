import Foundation

/// Pure Swift 6 `.ovpn` profile parser aligned with `src/openvpn/ovpn_parser.cpp`
/// and `src/provider/ovpn_import.cpp`.
public enum OvpnImportParser {
    public static let maxInputBytes = 512 * 1024

    public static func parse(
        _ rawText: String,
        suggestedName: String? = nil,
        existingIDs: Set<String> = [],
        secretVault: WorkspaceSecretVault? = nil
    ) throws -> OvpnImportResult {
        let byteCount = rawText.utf8.count
        guard byteCount > 0 else { throw OvpnImportError.emptyInput }
        guard byteCount <= maxInputBytes else { throw OvpnImportError.inputTooLarge(byteCount) }

        var remotes: [(host: String, port: Int, transport: String?)] = []
        var globalTransport = "udp"
        var remoteRandom = false
        var cipher = ""
        var legacyCipher: String?
        var dataCiphersSeen = false
        var dataCiphers: [String] = []
        var keyDirection = -1
        var tlsAuthSha1 = false
        var mtu = 1400
        var mssFix = 0
        var renegSec = 3600
        var renegBytes: UInt64 = 0
        var renegPkts: UInt64 = 0
        var keepaliveS = 10
        var keepaliveTimeoutS = 60
        var explicitExitNotify = 0
        var routeNoPull = false
        var pullFilters: [WorkspaceOvpnPullFilter] = []
        var verifyX509Name = ""
        var peerFingerprints: [String] = []
        var requiresInlineCa = false
        var requiresInlineCert = false
        var requiresInlineKey = false
        var requiresInlineTlsAuth = false
        var requiresInlineTlsCrypt = false
        var requiresInlineTlsCryptV2 = false
        var requiresInlineAuthUserPass = false
        var requiresInlinePeerFingerprint = false
        var authUserPassDeclared = false
        var declaredWrapMode = ""
        var inlineBlocks: [String: String] = [:]
        var warnings: [String] = []

        func claimWrapMode(_ mode: String) throws {
            if !declaredWrapMode.isEmpty && declaredWrapMode != mode {
                throw OvpnImportError.conflictingTlsWrapMode
            }
            declaredWrapMode = mode
        }

        func appendValidatedPin(_ rawPin: String) throws {
            guard let normalized = OvpnImportHelpers.normalizeSha256Pin(rawPin) else {
                throw OvpnImportError.invalidDirective(directive: "peer-fingerprint", detail: "无效的 SHA-256 指纹：\(rawPin)")
            }
            if !peerFingerprints.contains(normalized) {
                peerFingerprints.append(normalized)
            }
        }

        let lines = rawText
            .replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .split(separator: "\n", omittingEmptySubsequences: false)

        var idx = 0
        while idx < lines.count {
            let line = String(lines[idx]).trimmingCharacters(in: .whitespaces)
            idx += 1
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix(";") { continue }

            // Inline PEM/key/auth block: <ca> ... </ca>
            if line.hasPrefix("<"), line.hasSuffix(">"), !line.hasPrefix("</"), line.count > 2 {
                let tag = String(line.dropFirst().dropLast()).trimmingCharacters(in: .whitespaces).lowercased()
                let closing = "</\(tag)>"
                var bodyLines: [String] = []
                var closed = false
                while idx < lines.count {
                    let rawSub = String(lines[idx])
                    idx += 1
                    if rawSub.trimmingCharacters(in: .whitespaces).lowercased() == closing {
                        closed = true
                        break
                    }
                    bodyLines.append(rawSub)
                }
                guard closed else { throw OvpnImportError.unclosedInlineBlock(tag) }
                let trimmedBody = bodyLines.joined(separator: "\n").trimmingCharacters(in: .whitespacesAndNewlines)
                if tag == "peer-fingerprint" {
                    var foundPin = false
                    for rawFp in bodyLines {
                        let fp = rawFp.trimmingCharacters(in: .whitespacesAndNewlines)
                        if fp.isEmpty || fp.hasPrefix("#") || fp.hasPrefix(";") { continue }
                        try appendValidatedPin(fp)
                        foundPin = true
                    }
                    guard foundPin else { throw OvpnImportError.missingInlineBlock("peer-fingerprint") }
                    continue
                }
                if ["ca", "cert", "key", "tls-auth", "tls-crypt", "tls-crypt-v2", "auth-user-pass"].contains(tag) {
                    if trimmedBody.isEmpty {
                        if tag == "ca" { throw OvpnImportError.externalCaUnsupported("[inline]") }
                        throw OvpnImportError.missingInlineBlock(tag)
                    }
                    if tag == "tls-auth" || tag == "tls-crypt" || tag == "tls-crypt-v2" {
                        try claimWrapMode(tag)
                    }
                }
                inlineBlocks[tag] = trimmedBody
                continue
            }

            let tokens = try OvpnImportHelpers.tokenize(line)
            guard let directive = tokens.first?.lowercased() else { continue }
            switch directive {
            case "remote":
                guard tokens.count >= 2 else { throw OvpnImportError.invalidRemote(line) }
                let host = tokens[1]
                let port: Int
                if tokens.count >= 3, let p = Int(tokens[2]), (1...65535).contains(p) {
                    port = p
                } else if tokens.count >= 3 {
                    throw OvpnImportError.invalidRemote(line)
                } else {
                    port = 1194
                }
                let tr: String?
                if tokens.count >= 4 {
                    guard let parsedTr = OvpnImportHelpers.normalizeProto(tokens[3]) else {
                        throw OvpnImportError.invalidRemote(line)
                    }
                    tr = parsedTr
                } else {
                    tr = nil
                }
                remotes.append((host: host, port: port, transport: tr))
            case "remote-random":
                remoteRandom = true
            case "proto":
                guard tokens.count >= 2, let tr = OvpnImportHelpers.normalizeProto(tokens[1]) else {
                    throw OvpnImportError.invalidDirective(directive: "proto", detail: tokens.count >= 2 ? tokens[1] : "missing value")
                }
                globalTransport = tr
            case "dev", "dev-type":
                guard tokens.count >= 2 else {
                    throw OvpnImportError.invalidDirective(directive: directive, detail: "missing value")
                }
                let dev = tokens[1].lowercased()
                if dev.hasPrefix("tap") || !(dev == "tun" || dev.hasPrefix("tun") || dev.hasPrefix("utun")) {
                    throw OvpnImportError.unsupportedDevice(tokens[1])
                }
            case "cipher", "data-ciphers-fallback":
                guard tokens.count >= 2 else {
                    throw OvpnImportError.invalidDirective(directive: directive, detail: "missing value")
                }
                if let norm = OvpnImportHelpers.normalizeCipher(tokens[1]) {
                    cipher = norm
                    legacyCipher = nil
                } else {
                    legacyCipher = tokens[1]
                }
            case "data-ciphers", "ncp-ciphers":
                guard tokens.count >= 2 else {
                    throw OvpnImportError.invalidDirective(directive: directive, detail: "missing value")
                }
                dataCiphersSeen = true
                let list = tokens[1].split(separator: ":").compactMap { OvpnImportHelpers.normalizeCipher(String($0)) }
                guard !list.isEmpty else {
                    throw OvpnImportError.unsupportedCipher(tokens[1])
                }
                dataCiphers = list
            case "auth":
                if tokens.count >= 2 && tokens[1].uppercased() == "SHA1" {
                    tlsAuthSha1 = true
                }
            case "secret":
                throw OvpnImportError.invalidDirective(directive: "secret", detail: "不支持旧版静态密钥模式")
            case "key-direction":
                guard tokens.count >= 2, let kd = Int(tokens[1]), kd == 0 || kd == 1 else {
                    throw OvpnImportError.invalidDirective(directive: "key-direction", detail: "必须为 0 或 1")
                }
                keyDirection = kd
            case "tun-mtu":
                if tokens.count >= 2, let m = Int(tokens[1]), (576...9000).contains(m) {
                    mtu = min(m, 1500)
                }
            case "mssfix":
                if tokens.count == 1 {
                    mssFix = 1450
                } else if tokens.count >= 2, let m = Int(tokens[1]), (576...1500).contains(m) {
                    mssFix = m
                }
            case "keepalive":
                guard tokens.count >= 3, let iv = Int(tokens[1]), let to = Int(tokens[2]),
                      (0...65535).contains(iv), (0...86400).contains(to) else {
                    throw OvpnImportError.invalidDirective(directive: "keepalive", detail: "需要有效的间隔和 0 到 86400 秒的超时")
                }
                keepaliveS = min(iv, 3600)
                keepaliveTimeoutS = to
            case "ping":
                if tokens.count >= 2, let iv = Int(tokens[1]), (0...65535).contains(iv) {
                    keepaliveS = min(iv, 3600)
                }
            case "ping-restart":
                guard tokens.count >= 2, let to = Int(tokens[1]), (0...86400).contains(to) else {
                    throw OvpnImportError.invalidDirective(directive: "ping-restart", detail: "超时范围为 0 到 86400 秒")
                }
                keepaliveTimeoutS = to
            case "reneg-sec":
                if tokens.count >= 2, let r = Int(tokens[1]), (0...86400).contains(r) {
                    renegSec = r
                }
            case "reneg-bytes":
                guard tokens.count >= 2, let val = UInt64(tokens[1]) else {
                    throw OvpnImportError.invalidDirective(directive: "reneg-bytes", detail: "需要非负整数")
                }
                renegBytes = val
            case "reneg-pkts":
                guard tokens.count >= 2, let val = UInt64(tokens[1]) else {
                    throw OvpnImportError.invalidDirective(directive: "reneg-pkts", detail: "需要非负整数")
                }
                renegPkts = val
            case "explicit-exit-notify":
                if tokens.count == 1 {
                    explicitExitNotify = 1
                } else if let v = Int(tokens[1]), (0...65535).contains(v) {
                    explicitExitNotify = min(v, 10)
                }
            case "route-nopull":
                routeNoPull = true
            case "pull-filter":
                guard tokens.count >= 3 else {
                    throw OvpnImportError.invalidDirective(directive: "pull-filter", detail: "需要动作与非空前缀")
                }
                let action = tokens[1].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
                guard ["accept", "ignore", "reject"].contains(action) else {
                    throw OvpnImportError.invalidDirective(directive: "pull-filter", detail: "不支持的动作 \(tokens[1])")
                }
                let prefix = tokens[2]
                guard !prefix.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty else {
                    throw OvpnImportError.invalidDirective(directive: "pull-filter", detail: "前缀不能为空")
                }
                pullFilters.append(WorkspaceOvpnPullFilter(action: action, prefix: prefix))
            case "verify-x509-name":
                verifyX509Name = try OvpnImportHelpers.validateVerifyX509Name(tokens: tokens, line: line)
            case "peer-fingerprint":
                guard tokens.count == 2 else {
                    throw OvpnImportError.invalidDirective(
                        directive: "peer-fingerprint",
                        detail: tokens.count < 2 ? "缺少 SHA-256 证书指纹" : "参数过多"
                    )
                }
                let arg = tokens[1].trimmingCharacters(in: .whitespacesAndNewlines)
                guard !arg.isEmpty else {
                    throw OvpnImportError.invalidDirective(directive: "peer-fingerprint", detail: "证书指纹不能为空")
                }
                if arg.lowercased() == "[inline]" {
                    requiresInlinePeerFingerprint = true
                } else {
                    try appendValidatedPin(arg)
                }
            case "ca":
                let arg = tokens.count >= 2 ? tokens[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
                if arg.lowercased() == "[inline]" {
                    requiresInlineCa = true
                } else {
                    throw OvpnImportError.externalCaUnsupported(arg)
                }
            case "cert", "key":
                let arg = tokens.count >= 2 ? tokens[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
                if arg.lowercased() == "[inline]" {
                    if directive == "cert" { requiresInlineCert = true } else { requiresInlineKey = true }
                } else {
                    throw OvpnImportError.externalFileUnsupported(directive: directive, path: arg)
                }
            case "tls-auth":
                let arg = tokens.count >= 2 ? tokens[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
                try claimWrapMode("tls-auth")
                if arg.lowercased() == "[inline]" {
                    requiresInlineTlsAuth = true
                } else {
                    throw OvpnImportError.externalFileUnsupported(directive: "tls-auth", path: arg)
                }
                if tokens.count >= 3 {
                    guard let kd = Int(tokens[2]), kd == 0 || kd == 1 else {
                        throw OvpnImportError.invalidDirective(directive: "tls-auth", detail: "key-direction 必须为 0 或 1")
                    }
                    keyDirection = kd
                }
            case "tls-crypt", "tls-crypt-v2":
                let arg = tokens.count >= 2 ? tokens[1].trimmingCharacters(in: .whitespacesAndNewlines) : ""
                try claimWrapMode(directive)
                if arg.lowercased() == "[inline]" {
                    if directive == "tls-crypt" { requiresInlineTlsCrypt = true } else { requiresInlineTlsCryptV2 = true }
                } else {
                    throw OvpnImportError.externalFileUnsupported(directive: directive, path: arg)
                }
            case "auth-user-pass":
                authUserPassDeclared = true
                if tokens.count >= 2 {
                    let arg = tokens[1].trimmingCharacters(in: .whitespacesAndNewlines)
                    if arg.lowercased() == "[inline]" {
                        requiresInlineAuthUserPass = true
                    } else {
                        throw OvpnImportError.externalFileUnsupported(directive: "auth-user-pass", path: arg)
                    }
                }
            case "comp-lzo", "compress":
                warnings.append("已忽略不安全的 OpenVPN 压缩指令 \(directive)")
            default:
                break
            }
        }

        if let legacy = legacyCipher {
            if !dataCiphersSeen || dataCiphers.isEmpty {
                throw OvpnImportError.unsupportedCipher(legacy)
            }
            warnings.append("已忽略旧版加密算法 \(legacy)（已配置 AEAD data-ciphers）")
        }

        guard let primary = remotes.first else { throw OvpnImportError.missingRemote }
        let effectiveCipher = !dataCiphers.isEmpty ? dataCiphers[0] : (cipher.isEmpty ? "aes-256-gcm" : cipher)

        let caPem = inlineBlocks["ca"] ?? ""
        if requiresInlineCa && caPem.isEmpty { throw OvpnImportError.externalCaUnsupported("[inline]") }
        let certPem = inlineBlocks["cert"] ?? ""
        if requiresInlineCert && certPem.isEmpty { throw OvpnImportError.missingInlineBlock("cert") }
        let keyPem = inlineBlocks["key"] ?? ""
        if requiresInlineKey && keyPem.isEmpty { throw OvpnImportError.missingInlineBlock("key") }

        var tlsAuthMode = "none"
        var staticKeyPem = ""
        if let v2 = inlineBlocks["tls-crypt-v2"], !v2.isEmpty {
            tlsAuthMode = "tls-crypt-v2"
            staticKeyPem = v2
        } else if let tc = inlineBlocks["tls-crypt"], !tc.isEmpty {
            tlsAuthMode = "tls-crypt"
            staticKeyPem = tc
        } else if let ta = inlineBlocks["tls-auth"], !ta.isEmpty {
            tlsAuthMode = "tls-auth"
            staticKeyPem = ta
        }
        if requiresInlineTlsAuth && (inlineBlocks["tls-auth"] ?? "").isEmpty {
            throw OvpnImportError.missingInlineBlock("tls-auth")
        }
        if requiresInlineTlsCrypt && (inlineBlocks["tls-crypt"] ?? "").isEmpty {
            throw OvpnImportError.missingInlineBlock("tls-crypt")
        }
        if requiresInlineTlsCryptV2 && (inlineBlocks["tls-crypt-v2"] ?? "").isEmpty {
            throw OvpnImportError.missingInlineBlock("tls-crypt-v2")
        }
        if requiresInlinePeerFingerprint && peerFingerprints.isEmpty {
            throw OvpnImportError.missingInlineBlock("peer-fingerprint")
        }

        var username = ""
        var password = ""
        if let authBlock = inlineBlocks["auth-user-pass"] {
            let authLines = authBlock
                .split(separator: "\n", omittingEmptySubsequences: false)
                .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
            guard authLines.count >= 2 else {
                throw OvpnImportError.invalidDirective(
                    directive: "auth-user-pass",
                    detail: "内联 <auth-user-pass> 必须同时包含非空用户名与密码"
                )
            }
            username = authLines[0]
            password = authLines[1]
        } else if requiresInlineAuthUserPass {
            throw OvpnImportError.missingInlineBlock("auth-user-pass")
        } else if authUserPassDeclared {
            warnings.append("auth-user-pass 未包含内联凭据，请手动配置用户名与密码")
        }

        let primaryHost = OvpnImportHelpers.unbracketIPv6(primary.host)
        let cleanName = (suggestedName ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        let displayName = cleanName.isEmpty ? "OpenVPN \(primaryHost)" : cleanName
        let id = WorkspaceStore.newOutboundID(existing: existingIDs)

        // Set `ovpn_transport` strictly from global `proto`; keep per-remote overrides on `ovpn_remotes`.
        let allRemotes = remotes.map {
            OvpnImportHelpers.formatRemoteEntry(host: $0.host, port: $0.port, transport: $0.transport)
        }
        let extra = WorkspaceNodeExtraConfig(
            ovpnTransport: globalTransport,
            ovpnCipher: effectiveCipher,
            ovpnDataCiphers: dataCiphers,
            ovpnTlsAuthMode: tlsAuthMode,
            ovpnStaticKeyPem: staticKeyPem,
            ovpnKeyDirection: keyDirection >= 0 ? keyDirection : nil,
            ovpnTlsAuthSha1: tlsAuthSha1,
            ovpnRemoteRandom: remoteRandom,
            ovpnMtu: mtu,
            ovpnMssFix: mssFix,
            ovpnRouteNoPull: routeNoPull,
            ovpnRenegSec: renegSec,
            ovpnRenegBytes: renegBytes,
            ovpnRenegPkts: renegPkts,
            ovpnKeepaliveS: keepaliveS,
            ovpnKeepaliveTimeoutS: keepaliveTimeoutS,
            ovpnExplicitExitNotify: explicitExitNotify,
            ovpnRemotes: allRemotes,
            ovpnPullFilters: pullFilters
        )
        let node = WorkspaceNodeConfig(
            protocolName: WorkspaceNodeProtocol.openvpnClient.rawValue,
            server: primaryHost,
            port: primary.port,
            username: username,
            password: password,
            tls: WorkspaceTlsConfig(
                enabled: true,
                sni: verifyX509Name.isEmpty ? primaryHost : verifyX509Name,
                caPem: caPem,
                certSha256: peerFingerprints,
                clientCertPem: certPem,
                clientKeyPem: keyPem
            ),
            extra: extra
        )
        let rawOutbound = WorkspaceOutbound(
            id: id,
            name: displayName,
            kind: .protocol,
            node: node
        )
        try WorkspaceNodeValidator.validateOrThrow(rawOutbound)
        let outbound: WorkspaceOutbound
        if let secretVault {
            outbound = try secretVault.externalizeSecrets(in: rawOutbound)
        } else {
            outbound = rawOutbound
        }
        return OvpnImportResult(
            outbound: outbound,
            warnings: warnings,
            remoteCount: remotes.count,
            hasInlineCa: !caPem.isEmpty,
            hasInlineClientCert: !certPem.isEmpty && !keyPem.isEmpty,
            tlsAuthMode: tlsAuthMode
        )
    }
}
