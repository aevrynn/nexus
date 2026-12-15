#if canImport(SwiftUI)
import Foundation
import SwiftUI
import NexusCoreBridge

/// FlClash Bento-harmonized protocol-specific credential & parameter sections rendered inside `NodeEndpointEditorSheet`.
internal struct NodeEndpointProtocolFieldsSection: View {
    @Binding var draft: NodeEndpointDraft
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Section {
            switch draft.proto {
            case .vless:
                SecureField(draft.secretLabel("UUID", keys: ["password", "username"]), text: $draft.password)
                Picker("Flow", selection: $draft.flow) {
                    Text("无").tag("")
                    Text("xtls-rprx-vision").tag("xtls-rprx-vision")
                }
                Picker("UDP 封装", selection: $draft.packetEncoding) {
                    Text("默认").tag("")
                    Text("xudp").tag("xudp")
                    Text("packetaddr").tag("packetaddr")
                    Text("fixed").tag("fixed")
                }
                TextField("VLESS 抗量子加密 (可选)", text: $draft.encryption)
            case .trojan, .anytls:
                SecureField("密码", text: $draft.password)
            case .shadowsocks:
                Picker("加密算法", selection: $draft.method) {
                    ForEach(WorkspaceNodeProtocol.supportedSs2022Methods, id: \.self) { m in
                        Text(m).tag(m)
                    }
                }
                SecureField("密钥", text: $draft.password)
                Picker("UDP 模式", selection: $draft.packetEncoding) {
                    Text("默认").tag("")
                    Text("UDP-over-TCP v2").tag("uot")
                    Text("Native UDP").tag("native")
                }
            case .hysteria2:
                SecureField("密码", text: $draft.password)
                TextField("端口跳跃", text: $draft.extra.hy2Ports)
                SecureField("混淆密码", text: $draft.extra.hy2SalamanderPassword)
            case .tuic:
                TextField(draft.secretLabel("UUID", keys: ["username"]), text: $draft.username)
                SecureField(draft.secretLabel("密码", keys: ["password"]), text: $draft.password)
                Picker("拥塞控制", selection: $draft.extra.tuicCongestionControl) {
                    Text("BBR").tag("bbr")
                    Text("Cubic").tag("cubic")
                    Text("Reno").tag("reno")
                }
                Toggle("UDP over Stream", isOn: $draft.extra.tuicUdpOverStream)
                Picker("FinalMask", selection: $draft.extra.finalmaskType) {
                    Text("无").tag("")
                    Text("Salamander").tag("salamander")
                    Text("DTLS").tag("dtls")
                    Text("SRTP").tag("srtp")
                    Text("uTP").tag("utp")
                    Text("WeChat Video").tag("wechat-video")
                    Text("WireGuard").tag("wireguard")
                    Text("DNS").tag("dns")
                }
                if draft.extra.finalmaskType == "salamander" {
                    SecureField(draft.secretLabel("FinalMask 密码", keys: ["extra.finalmask_param"]), text: $draft.extra.finalmaskParam)
                } else if draft.extra.finalmaskType == "dns" {
                    TextField("FinalMask DNS 域名", text: $draft.extra.finalmaskParam)
                }
            case .naive:
                Picker("承载协议", selection: $draft.extra.naiveProtocol) {
                    Text("HTTP/2").tag("h2")
                    Text("HTTP/3").tag("h3")
                }
                .pickerStyle(.segmented)
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
            case .snell:
                Picker("版本", selection: Binding(
                    get: { draft.extra.snellVersion == 4 ? 4 : 6 },
                    set: { nextVer in
                        draft.extra.snellVersion = nextVer
                        if nextVer == 6 {
                            draft.extra.snellObfs = ""
                            draft.extra.snellObfsHost = ""
                            draft.extra.snellObfsUri = ""
                            if draft.extra.snellMode.isEmpty { draft.extra.snellMode = "default" }
                        } else {
                            draft.extra.snellMode = "default"
                            draft.extra.snellUserKey = ""
                        }
                    }
                )) {
                    Text("Snell v6").tag(6)
                    Text("Snell v4").tag(4)
                }
                .pickerStyle(.segmented)
                SecureField("PSK", text: $draft.password)
                if draft.extra.snellVersion == 6 {
                    Picker("传输模式", selection: $draft.extra.snellMode) {
                        Text("默认").tag("default")
                        Text("无塑形").tag("unshaped")
                        Text("原始").tag("unsafe-raw")
                    }
                    SecureField("用户密钥", text: $draft.extra.snellUserKey)
                } else {
                    Picker("混淆模式", selection: $draft.extra.snellObfs) {
                        Text("无").tag("")
                        Text("HTTP").tag("http")
                        Text("TLS").tag("tls")
                    }
                    if draft.extra.snellObfs == "http" || draft.extra.snellObfs == "tls" {
                        TextField("混淆域名", text: $draft.extra.snellObfsHost)
                    }
                    if draft.extra.snellObfs == "http" {
                        TextField("混淆路径", text: $draft.extra.snellObfsUri)
                    }
                }
            case .shadowtls:
                SecureField("密码", text: $draft.password)
                Toggle("严格 TLS 1.3", isOn: $draft.extra.shadowtlsStrictTls13)
            case .ssh:
                TextField("用户名", text: $draft.username)
                SecureField("密码 / 私钥", text: $draft.password)
                SecureField(draft.secretLabel("私钥口令 (可选)", keys: ["extra.ssh_private_key_passphrase"]), text: $draft.extra.sshPrivateKeyPassphrase)
                TextField("主机指纹 (SHA-256)", text: $draft.sshHostKeysText)
                TextField("客户端版本 (如 SSH-2.0-OpenSSH_9.6)", text: $draft.extra.sshClientVersion)
                TextField("加密算法", text: $draft.method)
            case .socks5, .http:
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
            case .masque:
                TextField("Authority", text: $draft.extra.masqueAuthority)
                Picker("协议版本", selection: $draft.extra.masqueVersion) {
                    Text("HTTP/3").tag(3)
                    Text("HTTP/2").tag(2)
                    Text("HTTP/1.1").tag(1)
                }
                .pickerStyle(.segmented)
                Toggle("禁止版本回退", isOn: $draft.extra.masqueDisableVersionFallback)
                TextField("连接路径", text: $draft.extra.masquePath)
                TextField("用户名", text: $draft.username)
                SecureField("令牌 / 密码", text: $draft.password)
                TextField("远端公钥", text: $draft.extra.masqueRemotePublicKey)
            case .tor:
                EmptyView()
            case .wireguard:
                SecureField("私钥", text: $draft.password)
                TextField("对端公钥", text: $draft.extra.wgPeerPublicKey)
                SecureField("预共享密钥", text: $draft.extra.wgPresharedKey)
                TextField("本地地址 (CIDR)", text: $draft.wgLocalAddressesText)
                TextField("保留字节", text: $draft.extra.wgReserved)
            case .tailscale:
                TextField("服务器 URL", text: $draft.extra.tsControlUrl)
                SecureField("授权密钥", text: $draft.extra.tsAuthKey)
                TextField("主机名", text: $draft.extra.tsHostname)
                TextField("出口节点", text: $draft.extra.tsExitNode)
                TextField("通告子网 (CIDR)", text: $draft.tsAdvertiseRoutesText)
                Toggle("临时节点", isOn: $draft.extra.tsEphemeral)
                Toggle("子网路由", isOn: $draft.extra.tsAcceptRoutes)
                Toggle("允许局域网", isOn: $draft.extra.tsExitNodeAllowLan)
            case .openvpnClient:
                Picker("传输协议", selection: $draft.extra.ovpnTransport) {
                    Text("UDP").tag("udp")
                    Text("TCP").tag("tcp")
                }
                .pickerStyle(.segmented)
                Picker("AEAD 算法", selection: $draft.extra.ovpnCipher) {
                    Text("aes-256-gcm").tag("aes-256-gcm")
                    Text("aes-128-gcm").tag("aes-128-gcm")
                    Text("chacha20-poly1305").tag("chacha20-poly1305")
                }
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
                Picker("控制通道认证", selection: $draft.extra.ovpnTlsAuthMode) {
                    Text("无").tag("")
                    Text("tls-crypt").tag("tls-crypt")
                    Text("tls-crypt-v2").tag("tls-crypt-v2")
                    Text("tls-auth").tag("tls-auth")
                }
                if !draft.extra.ovpnTlsAuthMode.isEmpty && draft.extra.ovpnTlsAuthMode != "none" {
                    TextField(
                        draft.secretLabel("静态密钥", keys: ["extra.ovpn_static_key_pem"]),
                        text: $draft.extra.ovpnStaticKeyPem,
                        axis: .vertical
                    )
                    .lineLimit(2...4)
                }
                Toggle("忽略推送路由", isOn: $draft.extra.ovpnRouteNoPull)
            case .openconnect:
                TextField("用户名", text: $draft.username)
                SecureField("密码", text: $draft.password)
                TextField("用户组", text: $draft.extra.ocGroup)
                SecureField("会话 Cookie", text: $draft.extra.ocCookie)
                Picker("动态口令", selection: $draft.extra.ocTokenMode) {
                    Text("无").tag("")
                    Text("TOTP").tag("totp")
                    Text("HOTP").tag("hotp")
                }
                if draft.extra.ocTokenMode == "totp" || draft.extra.ocTokenMode == "hotp" {
                    SecureField("动态口令密钥", text: $draft.extra.ocTokenSecret)
                }
                Toggle("DTLS", isOn: $draft.extra.ocDtls)
                TextField("User-Agent", text: $draft.extra.ocUserAgent)
            case .masqueClient:
                TextField("Authority", text: $draft.extra.masqueAuthority)
                Picker("协议版本", selection: $draft.extra.masqueVersion) {
                    Text("HTTP/3").tag(3)
                    Text("HTTP/2").tag(2)
                    Text("HTTP/1.1").tag(1)
                }
                .pickerStyle(.segmented)
                Toggle("禁止版本回退", isOn: $draft.extra.masqueDisableVersionFallback)
                TextField("连接路径", text: $draft.extra.masquePath)
                TextField("用户名", text: $draft.username)
                SecureField("令牌 / 密码", text: $draft.password)
                TextField("本地地址 (CIDR)", text: $draft.masqueLocalAddressesText)
                TextField("通告路由 (CIDR)", text: $draft.masqueAdvertiseRoutesText)
                TextField("远端公钥", text: $draft.extra.masqueRemotePublicKey)
            }
        } header: {
            HStack(spacing: 6) {
                Text(draft.proto.displayTitle)
                NexusCapsuleBadge("协议参数", tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
            }
        }
        #if os(iOS)
        .listRowBackground(theme.cardSurface)
        #endif
    }
}

internal struct NodeEndpointTlsSection: View {
    @Binding var draft: NodeEndpointDraft
    @Environment(\.nexusTheme) private var theme

    private var tlsActive: Bool {
        draft.tls.enabled || (draft.proto != .http && draft.proto != .vless)
    }

    private var supportsEch: Bool {
        draft.proto != .shadowtls && draft.proto != .openvpnClient && draft.proto != .openconnect
    }

    private var supportsTlsFragment: Bool {
        switch draft.proto {
        case .hysteria2, .tuic, .masque, .masqueClient:
            return false
        case .naive:
            return draft.extra.naiveProtocol != "h3"
        case .vless:
            return !(draft.transport.type == "xhttp" && draft.transport.xhttpProtocol == "h3")
        default:
            return true
        }
    }

    var body: some View {
        Section {
            if draft.proto == .http || draft.proto == .vless {
                Toggle("TLS", isOn: $draft.tls.enabled)
            }
            if tlsActive {
                TextField("SNI", text: $draft.tls.sni)
                TextField("TLS 指纹", text: $draft.tls.fingerprint)
                Picker("密钥交换 (PQ KEM)", selection: $draft.tls.keyExchange) {
                    Text("默认").tag("")
                    Text("X25519-MLKEM768").tag("x25519-mlkem768")
                    Text("仅 X25519-MLKEM768").tag("x25519-mlkem768-only")
                    Text("X25519").tag("x25519")
                }
                TextField("ALPN", text: $draft.alpnText)
                TextField("证书 SHA-256", text: $draft.certPinsText)
                if draft.proto == .vless {
                    TextField("REALITY 公钥", text: $draft.tls.realityPublicKey)
                    if !draft.tls.realityPublicKey.isEmpty {
                        TextField("REALITY Short ID", text: $draft.tls.realityShortId)
                        TextField("ML-DSA-65 验签公钥 (可选)", text: $draft.tls.realityMldsa65Verify)
                    }
                }
                if supportsEch {
                    Picker("ECH", selection: $draft.tls.echMode) {
                        Text("关闭").tag("")
                        Text("DNS 自动发现").tag("dns")
                        Text("静态配置").tag("static")
                    }
                    if draft.tls.echMode == "dns" {
                        TextField("ECH 查询域名", text: $draft.tls.echQueryServerName)
                    } else if draft.tls.echMode == "static" {
                        TextField("ECH Config (Base64)", text: $draft.tls.echConfig, axis: .vertical)
                            .lineLimit(2...4)
                    }
                }
                if draft.proto == .openvpnClient || draft.proto == .openconnect {
                    TextField("CA 证书", text: $draft.tls.caPem, axis: .vertical).lineLimit(2...4)
                    TextField("客户端证书", text: $draft.tls.clientCertPem, axis: .vertical).lineLimit(2...4)
                    TextField(
                        draft.secretLabel("客户端私钥", keys: ["tls.client_key_pem"]),
                        text: $draft.tls.clientKeyPem,
                        axis: .vertical
                    ).lineLimit(2...4)
                }
                if supportsTlsFragment {
                    Toggle("TLS 分片", isOn: $draft.tls.fragment)
                }
            }
        } header: {
            HStack(spacing: 6) {
                Text("TLS")
                if !draft.tls.realityPublicKey.isEmpty {
                    NexusCapsuleBadge("REALITY", tint: theme.signalEmerald, fill: theme.signalEmerald.opacity(theme.pillFillOpacity))
                } else if tlsActive {
                    NexusCapsuleBadge("已启用", tint: theme.signalEmerald, fill: theme.signalEmerald.opacity(theme.pillFillOpacity))
                }
            }
        }
        #if os(iOS)
        .listRowBackground(theme.cardSurface)
        #endif
    }
}

internal struct NodeEndpointTransportSection: View {
    @Binding var draft: NodeEndpointDraft
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Section {
            Picker("传输协议", selection: $draft.transport.type) {
                Text("直连 TCP").tag("")
                Text("WebSocket").tag("websocket")
                Text("HTTPUpgrade").tag("httpupgrade")
                Text("gRPC").tag("grpc")
                if draft.proto == .vless {
                    Text("XHTTP").tag("xhttp")
                }
            }
            if draft.proto == .vless || draft.proto == .trojan || draft.proto == .anytls {
                Picker("FinalMask", selection: $draft.extra.finalmaskType) {
                    Text("无").tag("")
                    Text("HTTP 伪装").tag("http")
                    Text("TLS 分片").tag("fragment")
                }
                if !draft.extra.finalmaskType.isEmpty {
                    TextField(draft.extra.finalmaskType == "http" ? "FinalMask Host (可选)" : "分片长度如 50-100", text: $draft.extra.finalmaskParam)
                }
            }
            if !draft.transport.type.isEmpty {
                if draft.transport.type == "grpc" {
                    TextField("Service Name", text: $draft.transport.serviceName)
                    TextField("Authority", text: $draft.transport.authority)
                } else {
                    TextField("Host", text: $draft.transport.host)
                    TextField("Path", text: $draft.transport.path)
                }
            }
        } header: {
            HStack(spacing: 6) {
                Text("传输层")
                if !draft.transport.type.isEmpty {
                    NexusCapsuleBadge(draft.transport.type.uppercased(), tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
                }
            }
        }
        #if os(iOS)
        .listRowBackground(theme.cardSurface)
        #endif
    }
}

internal struct NodeEndpointMultiplexSection: View {
    @Binding var draft: NodeEndpointDraft
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Section {
            Toggle("多路复用", isOn: $draft.multiplex.enabled)
            if draft.multiplex.enabled {
                Picker("协议", selection: $draft.multiplex.protocolName) {
                    Text("smux-v2").tag("smux-v2")
                    Text("h2mux").tag("h2mux")
                }
                .pickerStyle(.segmented)
                Toggle("填充混淆", isOn: $draft.multiplex.padding)
            }
        } header: {
            HStack(spacing: 6) {
                Text("多路复用")
                if draft.multiplex.enabled {
                    NexusCapsuleBadge(draft.multiplex.protocolName, tint: theme.accentText, fill: theme.accentFill.opacity(theme.pillFillOpacity))
                }
            }
        }
        #if os(iOS)
        .listRowBackground(theme.cardSurface)
        #endif
    }
}

internal struct NodeEndpointL3OptionsSection: View {
    @Binding var draft: NodeEndpointDraft
    @Environment(\.nexusTheme) private var theme

    var body: some View {
        Section {
            if draft.proto != .tailscale {
                TextField("MTU", text: $draft.mtuText)
            }
            Picker("UDP NAT 映射", selection: $draft.extra.l3UdpMapping) {
                Text("默认").tag("")
                Text("独立映射").tag("endpoint-independent")
                Text("地址相关").tag("address-dependent")
                Text("地址和端口相关").tag("address-port-dependent")
            }
            let forbidsSystemOnDemand = draft.proto == .openvpnClient || draft.proto == .openconnect
            Toggle("系统 TUN", isOn: Binding(
                get: { draft.extra.endpointSystem },
                set: { next in
                    draft.extra.endpointSystem = next
                    if next && forbidsSystemOnDemand {
                        draft.extra.endpointOnDemand = false
                    }
                }
            ))
            if draft.extra.endpointSystem {
                TextField("接口", text: $draft.extra.endpointInterfaceName)
            }
            Toggle("按需连接", isOn: Binding(
                get: { draft.extra.endpointOnDemand },
                set: { next in
                    draft.extra.endpointOnDemand = next
                    if next && forbidsSystemOnDemand {
                        draft.extra.endpointSystem = false
                    }
                }
            ))
            .disabled(forbidsSystemOnDemand && draft.extra.endpointSystem)
        } header: {
            HStack(spacing: 6) {
                Text("网络选项")
                NexusCapsuleBadge("L3", tint: theme.secondaryInk, fill: theme.wellSurface)
            }
        }
        #if os(iOS)
        .listRowBackground(theme.cardSurface)
        #endif
    }
}
#endif
