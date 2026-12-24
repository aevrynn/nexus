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
                    .disabled(working || status == .disconnecting || (stopped && !configured))
                }
                Section {
                    Button(configured ? "更换配置" : "导入 KDL 配置") { importing = true }
                        .disabled(working || !stopped)
                }
                if let failure {
                    Section { Text(failure).foregroundStyle(.red).textSelection(.enabled) }
                }
            }
            .navigationTitle("Nexus")
            .fileImporter(isPresented: $importing, allowedContentTypes: [.data]) { result in
                do {
                    let url = try result.get()
                    guard let config, url.startAccessingSecurityScopedResource() else { throw CocoaError(.fileReadNoPermission) }
                    defer { url.stopAccessingSecurityScopedResource() }
                    let data = try Data(contentsOf: url)
                    guard !data.isEmpty, String(data: data, encoding: .utf8) != nil else { throw CocoaError(.fileReadCorruptFile) }
                    try FileManager.default.createDirectory(at: config.deletingLastPathComponent(), withIntermediateDirectories: true)
                    try data.write(to: config, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
                    configured = true
                    failure = nil
                } catch { failure = error.localizedDescription }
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

    private func connect() async {
        guard !working, stopped else { return }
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
