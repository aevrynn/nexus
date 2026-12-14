#if os(macOS) || os(iOS)
import Foundation
import SwiftUI
import NexusCoreBridge
import NexusSharedUI

#if os(macOS)
/// macOS Local Inbounds (`Mixed / HTTP / SOCKS5`), Allow LAN, and Login Item controls.
/// Note: `lanPassword` is strictly excluded from SQLite `host_kv` per credential isolation invariant.
struct SettingsLocalInboundsSection: View {
    @Bindable var model: NexusAppModel

    var body: some View {
        Section("本地入站（Mixed / HTTP / SOCKS5）") {
            inboundProtocolRow(
                title: "Mixed",
                defaultListen: "127.0.0.1:7890",
                isEnabled: $model.hostConfig.desktop.enableMixed,
                listen: $model.hostConfig.desktop.mixedListen
            )
            .id("inbounds")
            inboundProtocolRow(
                title: "HTTP",
                defaultListen: "127.0.0.1:10809",
                isEnabled: $model.hostConfig.desktop.enableHttp,
                listen: $model.hostConfig.desktop.httpListen
            )
            inboundProtocolRow(
                title: "SOCKS5",
                defaultListen: "127.0.0.1:10808",
                isEnabled: $model.hostConfig.desktop.enableSocks,
                listen: $model.hostConfig.desktop.socksListen
            )

            Toggle("允许局域网连接", isOn: $model.hostConfig.desktop.allowLan)
            if model.hostConfig.desktop.allowLan {
                TextField("局域网用户名（可选）", text: $model.hostConfig.desktop.lanUsername)
                    .font(.body.monospaced())
                SecureField("局域网密码（可选，存入钥匙串）", text: $model.hostConfig.desktop.lanPassword)
                    .font(.body.monospaced())
            }

            HStack {
                Button("重置默认端口") {
                    model.hostConfig.desktop.mixedListen = "127.0.0.1:7890"
                    model.hostConfig.desktop.httpListen = "127.0.0.1:10809"
                    model.hostConfig.desktop.socksListen = "127.0.0.1:10808"
                }
                .buttonStyle(.bordered)
                Spacer()
                LabeledContent("开机自启", value: model.loginItemStatus.summaryText)
            }

            HStack {
                Button("启用自启") { model.registerLoginItem() }
                    .disabled(model.loginItemStatus == .enabled)
                Button("取消自启") {
                    Task { await model.unregisterLoginItem() }
                }
                .disabled(model.loginItemStatus != .enabled && model.loginItemStatus != .requiresApproval)
            }
        }
    }

    private func inboundProtocolRow(
        title: String,
        defaultListen: String,
        isEnabled: Binding<Bool>,
        listen: Binding<String>
    ) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Toggle(title, isOn: isEnabled)
                .font(.subheadline.weight(.semibold))
            if isEnabled.wrappedValue {
                HStack(spacing: 8) {
                    TextField(defaultListen, text: listen)
                        .font(.body.monospaced())
                    Button {
                        let target = listen.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines)
                        NexusByteFormat.copyToClipboard(target.isEmpty ? defaultListen : target)
                    } label: {
                        Image(systemName: "doc.on.doc")
                    }
                    .buttonStyle(.bordered)
                    .help("复制 \(title) 监听地址")
                    .accessibilityLabel("复制 \(title) 地址")

                    Button("默认") {
                        listen.wrappedValue = defaultListen
                    }
                    .buttonStyle(.bordered)
                    .disabled(listen.wrappedValue.trimmingCharacters(in: .whitespacesAndNewlines) == defaultListen)
                }
            }
        }
        .padding(.vertical, 2)
    }
}
#endif

/// Cross-platform TUN Mode & detailed parameter controls.
/// Respects macOS `utun` safe MTU ceiling (`AppleTunnelProfile.maxSafeMtu = 4064`).
struct SettingsTunSection: View {
    @Bindable var model: NexusAppModel
    #if os(macOS)
    @State private var showTunDetails: Bool = true
    private static let macMtuPresets: [Int] = [1280, 1400, 1500, AppleTunnelProfile.maxSafeMtu]
    @Environment(\.nexusTheme) private var theme
    #endif

    var body: some View {
        Section("TUN 模式") {
            #if os(macOS)
            Toggle("启用 TUN", isOn: $model.hostConfig.desktop.enableTun)
                .id("tun")
            Picker("接管方式", selection: $model.backend) {
                ForEach(AppleTunnelBackend.allCases, id: \.self) { item in
                    Text(item.displayName).tag(item)
                }
            }

            VStack(alignment: .leading, spacing: 8) {
                Stepper(
                    value: $model.hostConfig.desktop.tunMtu,
                    in: 1280...AppleTunnelProfile.maxSafeMtu,
                    step: 64
                ) {
                    LabeledContent("TUN MTU", value: "\(model.hostConfig.desktop.tunMtu)")
                        .monospacedDigit()
                }
                HStack(spacing: 6) {
                    ForEach(Self.macMtuPresets, id: \.self) { preset in
                        let isSelected = model.hostConfig.desktop.tunMtu == preset
                        Button {
                            model.hostConfig.desktop.tunMtu = preset
                        } label: {
                            Text("\(preset)")
                                .font(.caption.weight(isSelected ? .bold : .semibold).monospacedDigit())
                                .foregroundStyle(isSelected ? theme.accentFillInk : theme.secondaryInk)
                                .padding(.horizontal, 11)
                                .padding(.vertical, 5)
                                .background(
                                    isSelected ? theme.accentFill : theme.wellSurface,
                                    in: Capsule()
                                )
                        }
                        .buttonStyle(NexusPillButtonStyle())
                        .accessibilityAddTraits(isSelected ? .isSelected : [])
                    }
                    Spacer(minLength: 4)
                    Button("默认参数") {
                        resetMacTunDefaults()
                    }
                    .buttonStyle(.bordered)
                    .controlSize(.small)
                }
            }

            DisclosureGroup("TUN 详细参数", isExpanded: $showTunDetails) {
                TextField("网卡名", text: $model.hostConfig.desktop.tunInterfaceName)
                    .font(.body.monospaced())
                TextField("IPv4 CIDR", text: $model.hostConfig.desktop.tunInet4)
                    .font(.body.monospaced())
                TextField("IPv6 CIDR", text: $model.hostConfig.desktop.tunInet6)
                    .font(.body.monospaced())
                Toggle("自动路由", isOn: $model.hostConfig.desktop.tunAutoRoute)
                Toggle("排除私网", isOn: $model.hostConfig.desktop.tunRouteExcludePrivate)
                TextField("排除网段（逗号分隔）", text: tunExcludeBinding)
                    .font(.body.monospaced())
                if model.backend == .networkExtension {
                    Toggle("附加 HTTP 代理", isOn: $model.hostConfig.desktop.tunHttpProxyEnabled)
                    if model.hostConfig.desktop.tunHttpProxyEnabled {
                        let effective = AppleTunnelHttpProxyConfig.fromHostConfig(model.hostConfig)
                        LabeledContent("代理目标", value: effective.map { "\($0.host):\($0.port)" } ?? "地址无效")
                            .font(.caption.monospacedDigit())
                        TextField("HTTP 代理绕过（逗号分隔）", text: tunHttpBypassBinding)
                            .font(.body.monospaced())
                    }
                }
                TextField("绑定物理网卡（留空自动）", text: $model.hostConfig.desktop.bindInterface)
                    .font(.body.monospaced())
                udpMappingPicker
                udpFilteringPicker
            }
            #endif

            #if os(iOS)
            Stepper(
                value: $model.hostConfig.desktop.tunMtu,
                in: 1280...AppleTunnelProfile.maxSafeMtu,
                step: 64
            ) {
                LabeledContent("TUN MTU", value: "\(model.hostConfig.desktop.tunMtu)")
                    .monospacedDigit()
            }
            .id("tun")
            udpMappingPicker
            udpFilteringPicker
            #endif

            Toggle("自动网卡", isOn: $model.hostConfig.autoDetectInterface)
            #if os(macOS)
            Toggle("进程识别", isOn: $model.hostConfig.findProcess)
            #endif

            Stepper(value: $model.hostConfig.workers, in: 1...64) {
                LabeledContent("并发线程", value: "\(model.hostConfig.workers)")
                    .monospacedDigit()
            }

            #if os(iOS)
            Stepper(
                value: $model.hostConfig.maxEmittedOutbounds,
                in: 0...AppleHostConfig.maxIOSMaxEmittedOutbounds,
                step: 64
            ) {
                LabeledContent(
                    "出站上限",
                    value: model.hostConfig.maxEmittedOutbounds == 0 ? "无限制" : "\(model.hostConfig.maxEmittedOutbounds)"
                )
                .monospacedDigit()
            }
            #endif

            #if os(macOS)
            Picker("授权方式", selection: $model.tunElevationMode) {
                ForEach(TunElevationMode.allCases) { mode in
                    Text(mode.displayName).tag(mode)
                }
            }
            if model.showDaemonManagementControls {
                LabeledContent("后台服务", value: model.daemonState.summaryText)
                HStack {
                    if model.tunElevationMode == .persistentDaemon {
                        Button("启用服务") { model.registerDaemon() }
                            .disabled(model.daemonState == .enabled)
                    }
                    Button("停用服务") {
                        Task { await model.unregisterDaemon() }
                    }
                    .disabled(!model.daemonState.isRegisteredOrPending)
                }
            }
            #endif
        }
    }

    private var udpMappingPicker: some View {
        Picker("UDP 映射", selection: $model.hostConfig.desktop.tunUdpMapping) {
            Text("默认").tag("")
            Text("端点无关 (EIM)").tag("endpoint-independent")
            Text("地址相关 (ADM)").tag("address-dependent")
            Text("地址端口相关 (APDM)").tag("address-port-dependent")
        }
    }

    private var udpFilteringPicker: some View {
        Picker("UDP 过滤", selection: $model.hostConfig.desktop.tunUdpFiltering) {
            Text("默认 (严格)").tag("")
            Text("端点无关 (EIF)").tag("endpoint-independent")
            Text("地址相关 (ADF)").tag("address-dependent")
            Text("地址端口相关 (APDF)").tag("address-port-dependent")
        }
    }

    #if os(macOS)
    private var tunExcludeBinding: Binding<String> {
        Binding(
            get: { model.hostConfig.desktop.tunRouteExclude.joined(separator: ", ") },
            set: { raw in
                model.hostConfig.desktop.tunRouteExclude = raw
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
            }
        )
    }

    private var tunHttpBypassBinding: Binding<String> {
        Binding(
            get: { model.hostConfig.desktop.tunHttpProxyBypass.joined(separator: ", ") },
            set: { raw in
                model.hostConfig.desktop.tunHttpProxyBypass = raw
                    .split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
                    .filter { !$0.isEmpty }
            }
        )
    }

    private func resetMacTunDefaults() {
        model.hostConfig.desktop.tunInterfaceName = "utun"
        model.hostConfig.desktop.tunMtu = AppleTunnelProfile.maxSafeMtu
        model.hostConfig.desktop.tunInet4 = "172.19.0.1/30"
        model.hostConfig.desktop.tunInet6 = ""
        model.hostConfig.desktop.tunAutoRoute = true
        model.hostConfig.desktop.tunStrictRoute = false
        model.hostConfig.desktop.tunRouteExcludePrivate = true
        model.hostConfig.desktop.tunRouteExclude = []
        model.hostConfig.desktop.tunHttpProxyBypass = []
        model.hostConfig.desktop.tunUdpMapping = ""
        model.hostConfig.desktop.tunUdpFiltering = ""
    }
    #endif
}
#endif
