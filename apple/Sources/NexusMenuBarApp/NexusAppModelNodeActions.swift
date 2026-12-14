#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge

enum AppSection: String, CaseIterable, Identifiable, Hashable {
    case overview = "概览"
    case outbounds = "出站"
    case inbounds = "入站"
    case routing = "路由"
    case dns = "DNS"
    case connections = "连接"
    case logs = "日志"
    case settings = "设置"

    var id: String { rawValue }

    func localizedTitle(isEnglish: Bool) -> String {
        switch self {
        case .overview: isEnglish ? "Overview" : "概览"
        case .outbounds: isEnglish ? "Outbounds" : "出站"
        case .inbounds: isEnglish ? "Inbounds" : "入站"
        case .routing: isEnglish ? "Routing" : "路由"
        case .dns: "DNS"
        case .connections: isEnglish ? "Connections" : "连接"
        case .logs: isEnglish ? "Logs" : "日志"
        case .settings: isEnglish ? "Settings" : "设置"
        }
    }

    var systemImage: String {
        switch self {
        case .overview: "gauge.with.dots.needle.50percent"
        case .outbounds: "arrow.triangle.branch"
        case .inbounds: "arrow.down.to.line.compact"
        case .routing: "list.bullet.rectangle"
        case .dns: "globe"
        case .connections: "network"
        case .logs: "text.alignleft"
        case .settings: "gearshape"
        }
    }

    var supportsSearchFocus: Bool {
        switch self {
        case .outbounds, .routing, .connections, .logs:
            return true
        case .overview, .inbounds, .dns, .settings:
            return false
        }
    }
}

/// Manual proxy node, L3 endpoint CRUD, `.ovpn` profile import, and vault-aware Core
/// workspace composition/publishing actions for `NexusAppModel`.
extension NexusAppModel {
    static func makeComposerBridge(
        paths: AppleResolvedPaths,
        secretVault: WorkspaceSecretVault,
        embeddedHooks: EmbeddedCoreHooks?
    ) -> WorkspaceComposerBridge {
        #if os(iOS)
        let hooks = embeddedHooks ?? EmbeddedCoreHooks.embeddedCAPI()
        #else
        let hooks: EmbeddedCoreHooks
        if let embeddedHooks {
            hooks = embeddedHooks
        } else if EmbeddedCoreHooks.isEmbeddedCAPIAvailable() {
            hooks = EmbeddedCoreHooks.embeddedCAPI()
        } else {
            hooks = EmbeddedCoreHooks.cliBacked(coreBinaryPath: paths.coreBinaryPath)
        }
        #endif
        return WorkspaceComposerBridge(hooks: hooks, secretVault: secretVault)
    }

    var activePublishTarget: ApplePublishTarget {
        AppleStoragePaths.resolvePublishTarget(
            paths: resolvedPaths,
            daemonState: daemonState,
            tunElevationMode: tunElevationMode,
            backend: backend
        )
    }

    /// Composes the active workspace through `WorkspaceComposerBridge` (resolving Keychain refs
    /// strictly in memory and throwing before invoking Core if any ref is missing/untrusted) and
    /// atomically publishes the generated KDL to the live runtime handoff target (`0600`).
    @discardableResult
    func composeAndPublishActiveWorkspace() async throws -> (result: WorkspaceComposeResult, target: ApplePublishTarget) {
        let target = activePublishTarget
        var effectiveHost = hostConfig
        effectiveHost.applyResolvedPaths(resolvedPaths)
        let result = try await composerBridge.composeAndPublish(
            workspace: workspace,
            host: effectiveHost,
            secretsDir: target.secretsDir.path,
            outputConfigURL: target.configURL
        )
        return (result, target)
    }

    var canComposeLocally: Bool {
        if let hooks = embeddedCoreHooks {
            return hooks.composeWorkspace != nil
        }
        #if os(iOS)
        return EmbeddedCoreHooks.isEmbeddedCAPIAvailable()
        #elseif os(macOS)
        if EmbeddedCoreHooks.isEmbeddedCAPIAvailable() { return true }
        if let bin = resolvedPaths.coreBinaryPath, !bin.isEmpty {
            return FileManager.default.isExecutableFile(atPath: bin)
        }
        return false
        #else
        return false
        #endif
    }

    /// Publishes composed runtime KDL via `WorkspaceComposerBridge` and triggers daemon reload when running.
    /// Secret GC is deferred until confirmed publish (offline) or confirmed live reload (online).
    func applyWorkspaceAfterMutation(successStatus: String? = nil) async {
        if isRunning {
            _ = await reloadConfig()
            return
        }
        guard canComposeLocally else { return }
        do {
            let published = try await composeAndPublishActiveWorkspace()
            _ = await composerBridge.commitAppliedSecretGeneration(
                secretsDir: published.target.secretsDir.path,
                appliedSecretFiles: published.result.secretFiles
            )
            actionErrorMessage = nil
            if let successStatus { statusSummary = successStatus }
        } catch {
            actionErrorMessage = "生成运行配置失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func saveManualOutbound(_ outbound: WorkspaceOutbound) async {
        guard ensureStorageWritable() else { return }
        let isEdit = workspace.outbounds.contains(where: { $0.id == outbound.id })
        do {
            let next = try workspace.upsertingManualOutbound(outbound)
            let label = outbound.displayName
            let status = isEdit ? "已保存 \(label)" : "已新建 \(label)"
            if await saveWorkspaceDocument(next, successStatus: status) {
                await applyWorkspaceAfterMutation(successStatus: status)
            }
        } catch {
            actionErrorMessage = "出站校验失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }

    func importOvpnConfig(_ rawText: String, suggestedName: String? = nil) async {
        guard ensureStorageWritable() else { return }
        do {
            let existing = Set(workspace.outbounds.map(\.id))
            // Keep credentials plaintext in memory until `saveWorkspaceDocument` atomically stages
            // fresh UUID Keychain accounts and commits SQLite (rolling back cleanly on DB error).
            let result = try OvpnImportParser.parse(
                rawText,
                suggestedName: suggestedName,
                existingIDs: existing,
                secretVault: nil
            )
            let next = try workspace.upsertingManualOutbound(result.outbound)
            let status = "已导入 OpenVPN \(result.outbound.displayName)"
            if await saveWorkspaceDocument(next, successStatus: status) {
                await applyWorkspaceAfterMutation(successStatus: status)
            }
        } catch {
            actionErrorMessage = "导入 .ovpn 失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
        }
    }
}
#endif
