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
                    .disabled(working || saving || status == .disconnecting || (stopped && !configured))
                }
                Section {
                    Button(configured ? "更换配置" : "导入 KDL 配置") { importing = true }
                        .disabled(working || saving || !stopped)
                }
                if let failure {
                    Section { Text(failure).foregroundStyle(.red).textSelection(.enabled) }
                }
            }
            .navigationTitle("Nexus")
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
                Task { await importConfig(result) }
            }
            .task(id: phase) {
                guard phase == .active, !working else { return }
                configured = config.map { FileManager.default.fileExists(atPath: $0.path) } ?? false
                working = true
                defer { working = false }
                do {
                    let profiles = try await NETunnelProviderManager.loadAllFromPreferences()
                    manager = profiles.first { ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == providerID }
                    status = manager?.connection.status ?? .invalid
                } catch { failure = error.localizedDescription }
            }
            .onReceive(NotificationCenter.default.publisher(for: .NEVPNStatusDidChange)) { _ in
                status = manager?.connection.status ?? .invalid
            }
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
            let bridge = EmbeddedCoreBridge(hooks: .embeddedCAPI())
            try await bridge.importConfiguration(from: url, to: config)
            configured = true
            failure = nil
        } catch EmbeddedCoreError.validationFailed(let code) {
            failure = code == -1 ? "内核不可用，请检查应用安装。" : "配置校验失败，原配置已保留。"
        } catch { failure = error.localizedDescription }
    }

    private func connect() async {
        guard !working, !saving, stopped else { return }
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
            status = profile.connection.status
        } catch { failure = error.localizedDescription }
    }
}
