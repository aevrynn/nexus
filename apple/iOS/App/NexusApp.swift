import SwiftUI
import NetworkExtension
import UniformTypeIdentifiers
import NexusCoreBridge

@main
struct NexusApp: App {
    var body: some Scene { WindowGroup { ConnectionView() } }
}

@MainActor
private struct ConnectionView: View {
    @Environment(\.scenePhase) private var phase
    @State private var manager: NETunnelProviderManager?
    @State private var status: NEVPNStatus = .invalid
    @State private var importing = false
    @State private var refreshAttempt = 0
    @State private var refreshing = true
    @State private var loadFailure: String?
    @State private var working = false
    @State private var saving = false
    @State private var failure: String?
    @State private var configured = false

    private var bundleID: String { Bundle.main.bundleIdentifier ?? "org.nexus.apple" }
    private var providerID: String { bundleID + ".PacketTunnel" }
    private var launch: PacketTunnelLaunchConfig {
        PacketTunnelLaunchConfig(appGroupIdentifier: "group." + bundleID)
    }
    private var config: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: launch.appGroupIdentifier)?
            .appendingPathComponent(launch.configRelativePath)
    }
    private var stopped: Bool { status == .invalid || status == .disconnected }
    private var title: String {
        switch status {
        case .connected: "已连接"
        case .connecting: "正在连接"
        case .reasserting: "正在恢复"
        case .disconnecting: "正在断开"
        default: "未连接"
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    LabeledContent("VPN") {
                        Label(title, systemImage: status == .connected ? "checkmark.shield.fill" : "shield")
                            .foregroundStyle(status == .connected ? Color.green : .secondary)
                    }
                    Button(stopped ? "连接" : "断开") {
                        if stopped { Task { await connect() } }
                        else { manager?.connection.stopVPNTunnel() }
                    }
                    .disabled(refreshing || working || saving || status == .disconnecting || (stopped && (!configured || loadFailure != nil)))
                }
                Section {
                    Button(configured ? "更换配置" : "导入 KDL 配置") { importing = true }
                        .disabled(refreshing || working || saving || !stopped)
                }
                if let message = loadFailure ?? failure {
                    Section {
                        Text(message).foregroundStyle(.red).textSelection(.enabled)
                        if loadFailure != nil {
                            Button("重试") { refreshAttempt &+= 1 }.disabled(refreshing)
                        }
                    }
                }
            }
            .navigationTitle("Nexus")
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
                Task { await importConfig(result) }
            }
            .task(id: phase == .active && !working ? refreshAttempt : nil) {
                guard phase == .active, !working else { return }
                await refreshProfile()
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { notification in
                guard phase == .active, let connection = manager?.connection,
                      (notification.object as? NEVPNConnection) === connection else { return }
                applyStatus(connection.status)
            }
        }
    }

    private func applyStatus(_ next: NEVPNStatus) {
        if next == .connected { failure = nil }
        if next == .disconnected && (status == .connecting || status == .reasserting) {
            failure = "VPN 未能建立连接，请检查系统授权和当前配置后重试。"
        }
        status = next
    }

    private func refreshProfile() async {
        refreshing = true
        defer { if !Task.isCancelled { refreshing = false } }
        configured = config.map { FileManager.default.fileExists(atPath: $0.path) } ?? false
        do {
            let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
            guard !Task.isCancelled, phase == .active, !working else { return }
            manager = profiles.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID }
            applyStatus(manager?.connection.status ?? .invalid)
            loadFailure = nil
        } catch {
            guard !Task.isCancelled, phase == .active else { return }
            loadFailure = error.localizedDescription
        }
    }

    private func importConfig(_ result: Result<URL, Error>) async {
        guard stopped, !saving else { return }
        saving = true
        defer { saving = false }
        do {
            let url = try result.get()
            guard let config, url.startAccessingSecurityScopedResource() else { throw CocoaError(.fileReadNoPermission) }
            defer { url.stopAccessingSecurityScopedResource() }
            let bridge = EmbeddedCoreBridge(hooks: .embeddedCAPI(includeWorkspace: false))
            try await bridge.importConfiguration(from: url, to: config)
            configured = true
            failure = nil
        } catch EmbeddedCoreError.validationFailed(let code) {
            failure = code == -1 ? "内核不可用，请检查应用安装。" : "配置校验失败，原配置已保留。"
        } catch { failure = error.localizedDescription }
    }

    private func connect() async {
        guard !working, !saving, !refreshing, stopped, configured, loadFailure == nil else { return }
        working = true
        defer { working = false }
        failure = nil
        do {
            let profile = manager ?? NETunnelProviderManager()
            let tunnel = NETunnelProviderProtocol()
            tunnel.providerBundleIdentifier = providerID
            tunnel.serverAddress = "Nexus"
            tunnel.providerConfiguration = ["nexus_launch_json": try JSONEncoder().encode(launch)]
            profile.protocolConfiguration = tunnel
            profile.localizedDescription = "Nexus"
            profile.isEnabled = true
            try await profile.saveToPreferences()
            try await profile.loadFromPreferences()
            manager = profile
            try profile.connection.startVPNTunnel()
            applyStatus(profile.connection.status)
        } catch { failure = error.localizedDescription }
    }
}
