import Foundation

/// Pure user-facing display formatters and optimistic state-transition helpers shared by
/// macOS/iOS SwiftUI surfaces and unit tests (zero raw SDK/IPC/storage jargon).
public enum NexusDisplayCopy {
    public static func coreStateTitle(_ rawState: String) -> String {
        switch rawState.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "up":
            return "正常"
        case "down":
            return "异常"
        case "unknown":
            return "未测"
        case "running", "online", "connected":
            return "运行中"
        case "starting", "reloading":
            return "启动中"
        case "stopping":
            return "停止中"
        case "degraded", "error", "failed", "timeout":
            return "异常"
        case "stopped":
            return "已停止"
        case "idle", "offline", "":
            return "未连接"
        default:
            return rawState
        }
    }

    public static func outboundModeTitle(_ rawMode: String) -> String {
        switch rawMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "rule":
            return "规则"
        case "global":
            return "全局"
        case "direct":
            return "直连"
        default:
            return rawMode.isEmpty ? "规则" : rawMode
        }
    }

    public static func groupModeTitle(_ rawMode: String) -> String {
        switch rawMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "selector", "select":
            return "手动选择"
        case "url-test", "url_test":
            return "自动测速"
        case "fallback":
            return "故障转移"
        case "load-balance", "load_balance":
            return "负载均衡"
        default:
            return rawMode.isEmpty ? "手动选择" : rawMode
        }
    }

    public static func isCanonicalProxyGroup(tag: String, displayName: String? = nil) -> Bool {
        let normTag = tag.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let normName = displayName?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() ?? ""
        return normTag == WorkspaceDocument.canonicalProxyGroupTag
            || normTag == WorkspaceDocument.canonicalProxyGroupId
            || normName == WorkspaceDocument.canonicalProxyGroupTag
    }

    /// User-facing policy group title: canonical `proxy` / `"Proxy"` always presents as `"默认"`.
    public static func groupDisplayTitle(tag: String, displayName: String? = nil) -> String {
        let trimmedName = displayName?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let trimmedTag = tag.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerName = trimmedName.lowercased()
        let lowerTag = trimmedTag.lowercased()
        if lowerTag == WorkspaceDocument.canonicalProxyGroupTag || lowerTag == WorkspaceDocument.canonicalProxyGroupId {
            if trimmedName.isEmpty || lowerName == WorkspaceDocument.canonicalProxyGroupTag || trimmedName == "代理" {
                return "默认"
            }
            return trimmedName
        }
        if lowerName == WorkspaceDocument.canonicalProxyGroupTag {
            return "默认"
        }
        if !trimmedName.isEmpty {
            return trimmedName
        }
        return trimmedTag.isEmpty ? "默认" : trimmedTag
    }

    public static func groupDisplayTitle(_ group: OutboundGroupSnapshot) -> String {
        groupDisplayTitle(tag: group.tag, displayName: group.displayName)
    }

    /// User-facing outbound/target display title normalizing `direct`, `block`, and canonical `proxy` / `"Proxy"`.
    public static func outboundTargetDisplayTitle(_ rawTitle: String, fallbackTag: String = "") -> String {
        let trimmedTitle = rawTitle.trimmingCharacters(in: .whitespacesAndNewlines)
        let trimmedTag = fallbackTag.trimmingCharacters(in: .whitespacesAndNewlines)
        let lowerTitle = trimmedTitle.lowercased()
        let lowerTag = trimmedTag.lowercased()
        if lowerTitle == "direct" || (trimmedTitle.isEmpty && lowerTag == "direct") {
            return "直连"
        }
        if lowerTitle == "block" || lowerTitle == "reject"
            || (trimmedTitle.isEmpty && (lowerTag == "block" || lowerTag == "reject")) {
            return "拦截"
        }
        if lowerTitle == WorkspaceDocument.canonicalProxyGroupTag
            || lowerTitle == WorkspaceDocument.canonicalProxyGroupId
            || ((trimmedTitle.isEmpty || trimmedTitle == "代理")
                && (lowerTag == WorkspaceDocument.canonicalProxyGroupTag
                    || lowerTag == WorkspaceDocument.canonicalProxyGroupId)) {
            return "默认"
        }
        if !trimmedTitle.isEmpty {
            return trimmedTitle
        }
        return trimmedTag.isEmpty ? "默认" : trimmedTag
    }

    public static func uptimeText(seconds: UInt64) -> String {
        let hours = seconds / 3600
        let minutes = (seconds % 3600) / 60
        let secs = seconds % 60
        let mm = minutes < 10 ? "0\(minutes)" : "\(minutes)"
        let ss = secs < 10 ? "0\(secs)" : "\(secs)"
        return hours > 0 ? "\(hours):\(mm):\(ss)" : "\(mm):\(ss)"
    }

    public static func domainStrategyTitle(_ rawStrategy: String) -> String {
        switch rawStrategy.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "as-is":
            return "保持域名"
        case "ip-if-non-match":
            return "未命中时解析 IP"
        case "ip-on-demand":
            return "按需解析 IP"
        default:
            return rawStrategy.isEmpty ? "保持域名" : rawStrategy
        }
    }

    public static func dnsStrategyTitle(_ rawStrategy: String) -> String {
        switch rawStrategy.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "prefer_ipv4":
            return "优先 IPv4"
        case "prefer_ipv6":
            return "优先 IPv6"
        case "ipv4_only":
            return "仅 IPv4"
        case "ipv6_only":
            return "仅 IPv6"
        default:
            return rawStrategy.isEmpty ? "优先 IPv4" : rawStrategy
        }
    }

    public static func redactedFieldTitle(_ rawField: String) -> String {
        let key = rawField.trimmingCharacters(in: .whitespacesAndNewlines)
        switch key {
        case "password": return "密码"
        case "custom_kdl", "kdl", "raw_kdl": return "原始配置"
        case "tls.client_key_pem": return "客户端私钥"
        case "extra.ovpn_static_key_pem": return "静态密钥"
        case "extra.wg_preshared_key": return "预共享密钥"
        case "extra.hy2_salamander_password": return "混淆密码"
        case "extra.snell_userkey": return "用户密钥"
        case "extra.ts_auth_key": return "授权密钥"
        case "extra.oc_cookie": return "会话 Cookie"
        case "extra.oc_token_secret": return "动态口令密钥"
        case "extra.ssh_private_key_passphrase": return "SSH 私钥口令"
        case "url": return "订阅链接"
        default:
            if key.hasPrefix("more_urls.") {
                if let idx = Int(key.dropFirst("more_urls.".count)) {
                    return "备用订阅链接 #\(idx + 1)"
                }
                return "备用订阅链接"
            }
            if key.hasPrefix("header:") {
                let name = String(key.dropFirst("header:".count))
                return name.isEmpty ? "请求头" : "请求头 \(name)"
            }
            if key.hasPrefix("extra.wg_peers.") && key.hasSuffix(".preshared_key") {
                return "对端预共享密钥"
            }
            return "凭据"
        }
    }

    public static func networkTypeTitle(for network: AppleNetworkSnapshot) -> String {
        guard network.hasConnectivity else { return "网络未连接" }
        if network.isExpensive { return "蜂窝" }
        guard let raw = network.interfaceName?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              !raw.isEmpty
        else { return "可用网络" }
        if raw.hasPrefix("pdp_ip") { return "蜂窝" }
        if raw == "en0" || raw.hasPrefix("awdl") || raw.hasPrefix("llw") { return "Wi-Fi" }
        if raw.hasPrefix("en") || raw.hasPrefix("bridge") { return "以太网" }
        return "可用网络"
    }

    public static func connectionInboundLabel(inbound: String, listener: Int) -> String {
        let trimmed = inbound.trimmingCharacters(in: .whitespacesAndNewlines)
        if !trimmed.isEmpty { return trimmed }
        return listener > 0 ? "入站 #\(listener)" : "本地入站"
    }

    public static func restartReasonTitle(_ rawReason: String) -> String {
        switch rawReason.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
        case "listeners", "inbounds": return "监听入站"
        case "dns", "dns-listen", "dns-fakeip", "dns-root": return "DNS"
        case "tun": return "TUN"
        case "endpoints": return "端点"
        case "workers": return "工作线程"
        case "control", "control_api": return "控制接口"
        case "state": return "状态存储"
        case "log": return "日志"
        case "ntp": return "NTP"
        case "services": return "本地服务"
        case "routing": return "路由"
        case "outbounds": return "出站"
        case "certificate-provider": return "证书提供者"
        default:
            let trimmed = rawReason.trimmingCharacters(in: .whitespacesAndNewlines)
            return trimmed.isEmpty ? "配置变更" : trimmed
        }
    }

    public static func restartRequiredSummary(reasons: [String]) -> String {
        let labels = reasons.map(restartReasonTitle).filter { !$0.isEmpty }
        if labels.isEmpty { return "需重启生效" }
        return "需重启 · \(labels.joined(separator: " / "))"
    }

    public static func componentStatusLabel(name: String, health: ComponentHealthSnapshot) -> String {
        if health.state.lowercased() == "disabled" { return "\(name) · 关闭" }
        if health.healthy {
            return health.count > 0 ? "\(name) · \(health.count) 活跃" : "\(name) · 正常"
        }
        let state = health.state.isEmpty ? "异常" : coreStateTitle(health.state)
        return "\(name) · \(state)"
    }

    public static func friendlyErrorMessage(_ error: Error) -> String {
        if let sockError = error as? ControlSocketError {
            switch sockError {
            case .connectFailed:
                return "未连接服务"
            case .serverError(let detail):
                switch detail.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() {
                case "unknown-group": return "未找到策略组"
                case "reload-unavailable": return "需重启生效"
                default: return "服务通信失败"
                }
            case .invalidRequest, .pathTooLong, .socketFailed, .ioFailed, .replyTooLarge, .invalidReply:
                return "服务通信失败"
            }
        }
        if let shareError = error as? ShareLinkError {
            switch shareError {
            case .missingScheme: return "缺少协议头"
            case .unsupportedScheme(let s): return "不支持的协议：\(s)"
            case .unsupportedVersion(let v): return "不支持的版本：\(v)"
            case .invalidAuthority: return "服务器地址格式无效"
            case .invalidCredential: return "凭据格式无效"
            }
        }
        if let schemaError = error as? WorkspaceSchemaError {
            switch schemaError {
            case .missingSchemaVersion, .invalidSchemaVersionType, .invalidJSON:
                return "配置格式无效"
            case .unsupportedSchemaVersion(let v):
                return "配置版本不兼容（v\(v)）"
            }
        }
        if error is WorkspaceStoreError {
            return "本地存储写入失败"
        }
        if let dbError = error as? NexusDatabaseError {
            switch dbError {
            case .unsupportedSchemaVersion(let ver):
                return "数据版本不兼容（v\(ver)，需 v\(NexusClientDatabase.schemaVersion)）"
            case .corruptSchema:
                return "本地数据损坏或不完整"
            case .sqlite, .invalidUTF8, .encodingFailed:
                return "本地存储读写失败"
            }
        }
        if let bridgeError = error as? WorkspaceBridgeError {
            switch bridgeError {
            case .hookUnavailable: return "核心未就绪"
            case .emptyPassphrase: return "同步口令为空"
            case .emptySelection: return "未选择导出项"
            case .rawConfigNotShareable: return "原始配置不支持分享"
            case .invalidShareURI(let reason): return reason.isEmpty ? "分享链接无效" : "分享链接无效：\(reason)"
            case .invalidEnvelopeFormat: return "格式不支持"
            case .invalidJSON: return "配置解析失败"
            case .coreRejected: return "配置应用失败"
            }
        }
        if let secretError = error as? WorkspaceSecretError {
            switch secretError {
            case .keychainStoreFailed: return "保存凭据失败"
            case .keychainSecretMissing(_, let field):
                return "缺少凭据（\(redactedFieldTitle(field))）"
            case .untrustedKeychainReference: return "凭据校验失败"
            }
        }
        if let pathError = error as? ApplePathValidationError {
            switch pathError {
            case .overridesDisallowedInSandbox: return "沙盒环境不支持自定义路径"
            case .relativePathNotAllowed: return "请填写完整路径"
            case .containsControlCharacters: return "路径包含无效字符"
            case .coreBinaryNotFound: return "未找到核心程序"
            case .coreBinaryNotExecutable: return "核心程序无法执行"
            case .unsafeWorldWritableBinary: return "核心程序权限不安全"
            case .symlinkRejected: return "不支持符号链接路径"
            case .hazardousCacheDataOverlap: return "缓存目录不能覆盖数据目录"
            }
        }
        if error is DaemonElevationError {
            return "服务路径无效"
        }
        if let coreError = error as? EmbeddedCoreError {
            switch coreError {
            case .alreadyRunning: return "核心已在运行"
            case .notRunning: return "核心未运行"
            case .invalidConfigurationPath: return "配置路径无效"
            case .startFailed: return "核心启动失败"
            case .unexpectedExit: return "核心异常退出"
            case .validationFailed: return "配置校验失败"
            case .tunBridgeFailed: return "TUN 隧道桥接失败"
            }
        }
        if let httpError = error as? HttpControlError {
            switch httpError {
            case .invalidURL:
                return "控制地址无效"
            case .invalidResponse:
                return "控制响应无效"
            case .httpStatus(let code, _):
                switch code {
                case 401, 403:
                    return "凭据无效 · 检查钥匙串"
                case 404:
                    return "操作不支持"
                case 500...599:
                    return "核心请求失败"
                default:
                    return "请求失败（\(code)）"
                }
            }
        }
        if let urlError = error as? URLError {
            switch urlError.code {
            case .cannotConnectToHost, .networkConnectionLost, .notConnectedToInternet:
                return "无法连接核心"
            case .timedOut:
                return "连接超时"
            case .cancelled:
                return "已取消"
            default:
                return "网络异常"
            }
        }
        let desc = error.localizedDescription.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !desc.isEmpty else { return "操作失败" }
        let lower = desc.lowercased()
        if lower.contains("errno") || lower.contains("sqlite") || lower.contains("kdl")
            || lower.contains("composeworkspace") || lower.contains("nexus/1") || desc.contains("/") {
            return "操作失败"
        }
        return desc
    }
}

/// Deterministic optimistic state-transition helper with monotonic generation tokens
/// guaranteeing exact rollback and rejecting stale responses from overlapping async calls.
public struct OptimisticTransition<Value: Equatable & Sendable>: Sendable, Equatable {
    public private(set) var current: Value
    public private(set) var pendingFrom: Value?
    public private(set) var generation: UInt64

    public init(initial: Value) {
        self.current = initial
        self.pendingFrom = nil
        self.generation = 0
    }

    @discardableResult
    public mutating func begin(to target: Value) -> (previous: Value, generation: UInt64) {
        let baseline = pendingFrom ?? current
        generation &+= 1
        pendingFrom = baseline
        current = target
        return (baseline, generation)
    }

    public mutating func syncConfirmed(_ confirmed: Value) {
        current = confirmed
        pendingFrom = nil
    }

    @discardableResult
    public mutating func commit(_ confirmed: Value, for token: UInt64? = nil) -> Bool {
        if let token, token != generation { return false }
        current = confirmed
        pendingFrom = nil
        return true
    }

    @discardableResult
    public mutating func rollback(for token: UInt64? = nil) -> Value? {
        if let token, token != generation { return nil }
        if let previous = pendingFrom {
            current = previous
        }
        pendingFrom = nil
        return current
    }
}

/// Normalizes a section raw value when transitioning an adaptive container into a compact tab bar
/// that displays a primary subset of sections, preventing untagged-tab stranding.
public enum CompactTabNormalizer {
    public static func normalize<Section: Equatable>(
        selected: Section,
        compactTabs: [Section],
        fallback: Section
    ) -> Section {
        compactTabs.contains(selected) ? selected : fallback
    }
}
