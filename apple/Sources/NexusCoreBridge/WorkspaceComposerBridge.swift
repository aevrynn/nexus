import Foundation

/// Swift 6 actor bridging Core C-ABI Workspace v2 composition, canonical 5-tier
/// subscription refresh, sandboxed `raw_kdl` `--host-override`, `nexus://share/v1/`, and E2EE sync.
public actor WorkspaceComposerBridge {
    public static let shareURIPrefix = "nexus://share/v1/"
    public static let maxShareURIBytes = 384 * 1024

    // Discover the bundled library on the workspace actor, after UI startup.
    private let injectedHooks: EmbeddedCoreHooks?
    private lazy var hooks = injectedHooks ?? EmbeddedCoreHooks.embeddedCAPI()
    private let secretVault: WorkspaceSecretVault
    private var activeSecretFilesByDir: [String: [String]] = [:]
    private var previousSecretFilesByDir: [String: [String]] = [:]
    private var preExistingSecretFilesByDir: [String: [String]] = [:]

    public init(hooks: EmbeddedCoreHooks? = nil, secretVault: WorkspaceSecretVault = .live()) {
        self.injectedHooks = hooks
        self.secretVault = secretVault
    }

    public var canRefreshSubscriptions: Bool { hooks.refreshSubscription != nil }

    public func refreshedWorkspace(
        workspace: WorkspaceDocument,
        subscriptionID: String,
        payload: String,
        usage incoming: WorkspaceSubscriptionUsage,
        nowMs: Int64
    ) throws -> WorkspaceDocument {
        let result = try refreshSubscription(
            workspace: workspace, subscriptionID: subscriptionID, payload: payload, nowMs: nowMs
        )
        guard result.ok else {
            throw WorkspaceBridgeError.coreRejected(code: -2, message: result.errors.first ?? "")
        }
        var updated = try WorkspaceDocument.decodeCanonicalJSON(result.workspaceJSON)
        guard let index = updated.subscriptions.firstIndex(where: { $0.id == subscriptionID }) else {
            throw WorkspaceBridgeError.invalidJSON("Missing refreshed subscription")
        }
        var usage = updated.subscriptions[index].usage
        if incoming.uploadBytes >= 0 { usage.uploadBytes = incoming.uploadBytes }
        if incoming.downloadBytes >= 0 { usage.downloadBytes = incoming.downloadBytes }
        if incoming.totalBytes >= 0 { usage.totalBytes = incoming.totalBytes }
        if incoming.expireUnixSec >= 0 { usage.expireUnixSec = incoming.expireUnixSec }
        if !incoming.profileTitle.isEmpty { usage.profileTitle = incoming.profileTitle }
        updated.subscriptions[index].usage = usage
        updated.subscriptions[index].updatedAtMs = nowMs
        return updated
    }

    public func compose(
        workspace: WorkspaceDocument,
        host: AppleHostConfig,
        secretsDir: String,
        activeProfileID: String = ""
    ) throws -> WorkspaceComposeResult {
        if let rawConfig = workspace.activeRawConfig {
            guard hooks.composeRawKdlOverride != nil else {
                throw WorkspaceBridgeError.hookUnavailable("composeRawKdlOverride")
            }
            let resolvedRaw = try secretVault.resolveSecrets(in: rawConfig)
            let dnsOnlyWorkspace = resolvedRaw.overrideDns
                ? WorkspaceSecretVault.redactSensitiveSecrets(in: workspace)
                : nil
            return try composeRawKdlOverride(
                rawKdl: resolvedRaw.kdl,
                host: host,
                secretsDir: secretsDir,
                workspace: dnsOnlyWorkspace,
                untrusted: resolvedRaw.untrusted,
                overrideDns: resolvedRaw.overrideDns
            )
        }
        guard let hook = hooks.composeWorkspace else {
            throw WorkspaceBridgeError.hookUnavailable("composeWorkspace")
        }
        snapshotPreExistingSecretsIfNeeded(secretsDir: secretsDir)
        // Resolve Keychain references strictly in memory and throw BEFORE invoking Core
        // if any reference is untrusted, unbound, or missing from Keychain.
        let resolvedWorkspace = try secretVault.resolveSecrets(in: workspace)
        let wsJSON = try resolvedWorkspace.encodeCanonicalJSON(pretty: false)
        let hostJSON = try host.encodeCoreCanonicalJSON(pretty: false)
        let raw = hook(wsJSON, hostJSON, secretsDir, activeProfileID)
        guard !raw.resultJSON.isEmpty else {
            throw WorkspaceBridgeError.coreRejected(code: raw.code, message: raw.errorMessage)
        }
        let decoded = try Self.decodeResult(WorkspaceComposeResult.self, from: raw.resultJSON)
        try Self.ensureFailClosed(code: raw.code, ok: decoded.ok, errors: decoded.errors, errorMessage: raw.errorMessage)
        return decoded
    }

    /// Composes `workspace` + `host` through vault-aware resolution and atomically publishes
    /// the generated KDL to `outputConfigURL` (`0600`) BEFORE daemon reload is requested.
    /// Does NOT garbage-collect secret files here; callers MUST invoke `commitAppliedSecretGeneration`
    /// only AFTER live reload / apply succeeds so active-generation secrets are never deleted early.
    @discardableResult
    public func composeAndPublish(
        workspace: WorkspaceDocument,
        host: AppleHostConfig,
        secretsDir: String,
        outputConfigURL: URL,
        activeProfileID: String = ""
    ) throws -> WorkspaceComposeResult {
        let result = try compose(
            workspace: workspace,
            host: host,
            secretsDir: secretsDir,
            activeProfileID: activeProfileID
        )
        guard result.ok, !result.kdl.isEmpty else {
            let detail = result.errors.isEmpty
                ? "Core compose produced no runnable configuration"
                : result.errors.joined(separator: "; ")
            throw WorkspaceBridgeError.coreRejected(code: 1, message: detail)
        }
        try WorkspaceStore.atomicWrite0600(data: Data(result.kdl.utf8), to: outputConfigURL)
        return result
    }

    /// Confirms `appliedSecretFiles` as the active generation for `secretsDir` AFTER publication
    /// and live reload succeed, retaining the immediately preceding generation's secret files and
    /// pruning only older unreferenced `.secret`/`.pem`/`.ech` files.
    @discardableResult
    public func commitAppliedSecretGeneration(
        secretsDir: String,
        appliedSecretFiles: [String],
        previousSecretFiles: [String]? = nil
    ) -> [URL] {
        let trimmed = secretsDir.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }
        let dirURL = URL(fileURLWithPath: trimmed, isDirectory: true)
            .resolvingSymlinksInPath()
            .standardizedFileURL
        let key = dirURL.path
        let retainedPrevious = previousSecretFiles
            ?? activeSecretFilesByDir[key]
            ?? preExistingSecretFilesByDir[key]
            ?? []
        let deleted = WorkspaceSubscriptionHelpers.gcOrphanSecretFiles(
            in: dirURL,
            activeSecretFiles: appliedSecretFiles,
            previousGenerationSecretFiles: retainedPrevious,
            composeOk: true
        )
        previousSecretFilesByDir[key] = retainedPrevious
        activeSecretFilesByDir[key] = appliedSecretFiles
        preExistingSecretFilesByDir.removeValue(forKey: key)
        return deleted
    }

    public func trackedSecretGeneration(
        forSecretsDir secretsDir: String
    ) -> (active: [String], previous: [String]) {
        let key = URL(fileURLWithPath: secretsDir, isDirectory: true)
            .resolvingSymlinksInPath()
            .standardizedFileURL
            .path
        return (activeSecretFilesByDir[key] ?? [], previousSecretFilesByDir[key] ?? [])
    }

    private func snapshotPreExistingSecretsIfNeeded(secretsDir: String) {
        let trimmed = secretsDir.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return }
        let dirURL = URL(fileURLWithPath: trimmed, isDirectory: true)
            .resolvingSymlinksInPath()
            .standardizedFileURL
        let key = dirURL.path
        guard activeSecretFilesByDir[key] == nil, preExistingSecretFilesByDir[key] == nil else { return }
        let managedExts: Set<String> = ["secret", "pem", "ech"]
        guard let entries = try? FileManager.default.contentsOfDirectory(
            at: dirURL,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsSubdirectoryDescendants]
        ) else {
            preExistingSecretFilesByDir[key] = []
            return
        }
        var existing: [String] = []
        for url in entries where managedExts.contains(url.pathExtension.lowercased()) {
            guard let vals = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
                  vals.isRegularFile == true,
                  vals.isSymbolicLink != true
            else { continue }
            existing.append(url.resolvingSymlinksInPath().standardizedFileURL.path)
        }
        preExistingSecretFilesByDir[key] = existing
    }

    /// Invokes Core's canonical parser & 5-tier matcher via `nexus_core_workspace_refresh_subscription`.
    public func refreshSubscription(
        workspace: WorkspaceDocument,
        subscriptionID: String,
        payload: String,
        format: String = "auto",
        nowMs: Int64 = Int64(Date().timeIntervalSince1970 * 1000)
    ) throws -> WorkspaceRefreshResult {
        guard let hook = hooks.refreshSubscription else {
            throw WorkspaceBridgeError.hookUnavailable("refreshSubscription")
        }
        let wsJSON = try workspace.encodeCanonicalJSON(pretty: false)
        let raw = hook(wsJSON, subscriptionID, payload, format, nowMs)
        guard !raw.resultJSON.isEmpty else {
            throw WorkspaceBridgeError.coreRejected(code: raw.code, message: raw.errorMessage)
        }
        let decoded = try Self.decodeResult(WorkspaceRefreshResult.self, from: raw.resultJSON)
        try Self.ensureFailClosed(code: raw.code, ok: decoded.ok, errors: decoded.errors, errorMessage: raw.errorMessage)
        return decoded
    }

    /// Invokes sandboxed `nexus_core_compose_raw_kdl_override` (`--host-override` AST merge).
    public func composeRawKdlOverride(
        rawKdl: String,
        host: AppleHostConfig,
        secretsDir: String,
        workspace: WorkspaceDocument? = nil,
        untrusted: Bool = false,
        overrideDns: Bool = false
    ) throws -> WorkspaceComposeResult {
        if WorkspaceSecretVault.hasAnyKeychainScheme(rawKdl) {
            throw WorkspaceSecretError.untrustedKeychainReference(field: "raw_kdl")
        }
        guard let hook = hooks.composeRawKdlOverride else {
            throw WorkspaceBridgeError.hookUnavailable("composeRawKdlOverride")
        }
        snapshotPreExistingSecretsIfNeeded(secretsDir: secretsDir)
        let hostJSON = try host.encodeCoreCanonicalJSON(pretty: false)
        let wsJSON = try workspace?.encodeCanonicalJSON(pretty: false) ?? ""
        let raw = hook(rawKdl, hostJSON, secretsDir, wsJSON, untrusted, overrideDns)
        guard !raw.resultJSON.isEmpty else {
            throw WorkspaceBridgeError.coreRejected(code: raw.code, message: raw.errorMessage)
        }
        let decoded = try Self.decodeResult(WorkspaceComposeResult.self, from: raw.resultJSON)
        try Self.ensureFailClosed(code: raw.code, ok: decoded.ok, errors: decoded.errors, errorMessage: raw.errorMessage)
        return decoded
    }

    public func exportShare(
        workspace: WorkspaceDocument,
        entityIDs: [String]
    ) throws -> WorkspaceShareExportResult {
        guard !entityIDs.isEmpty else { throw WorkspaceBridgeError.emptySelection }
        let selectedSet = Set(entityIDs)
        for rawCfg in workspace.rawConfigs where selectedSet.contains(rawCfg.id) {
            throw WorkspaceBridgeError.rawConfigNotShareable(rawCfg.id)
        }
        guard let hook = hooks.exportShare else {
            throw WorkspaceBridgeError.hookUnavailable("exportShare")
        }
        let resolvedWorkspace = try secretVault.resolveSecrets(in: workspace)
        let wsJSON = try resolvedWorkspace.encodeCanonicalJSON(pretty: false)
        let raw = hook(wsJSON, entityIDs)
        guard !raw.resultJSON.isEmpty else {
            throw WorkspaceBridgeError.coreRejected(code: raw.code, message: raw.errorMessage)
        }
        let decoded = try Self.decodeResult(WorkspaceShareExportResult.self, from: raw.resultJSON)
        try Self.ensureFailClosed(code: raw.code, ok: decoded.ok, errors: decoded.errors, errorMessage: raw.errorMessage)
        return decoded
    }

    public func importShare(
        workspace: WorkspaceDocument,
        uri: String,
        subscriptionID: String = ""
    ) throws -> WorkspaceShareImportResult {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard trimmed.hasPrefix(Self.shareURIPrefix), trimmed.count > Self.shareURIPrefix.count else {
            throw WorkspaceBridgeError.invalidShareURI("前缀无效")
        }
        guard trimmed.utf8.count <= Self.maxShareURIBytes else {
            throw WorkspaceBridgeError.invalidShareURI("超过 384 KiB")
        }
        guard let hook = hooks.importShare else {
            throw WorkspaceBridgeError.hookUnavailable("importShare")
        }
        let wsJSON = try workspace.encodeCanonicalJSON(pretty: false)
        let raw = hook(wsJSON, trimmed, subscriptionID)
        guard !raw.resultJSON.isEmpty else {
            throw WorkspaceBridgeError.coreRejected(code: raw.code, message: raw.errorMessage)
        }
        let decoded = try Self.decodeResult(WorkspaceShareImportResult.self, from: raw.resultJSON)
        try Self.ensureFailClosed(code: raw.code, ok: decoded.ok, errors: decoded.errors, errorMessage: raw.errorMessage)
        return decoded
    }

    public func sealSync(
        workspace: WorkspaceDocument,
        passphrase: String,
        deviceLabel: String,
        secretsDir: String = ""
    ) throws -> WorkspaceSyncSealResult {
        guard !passphrase.isEmpty else { throw WorkspaceBridgeError.emptyPassphrase }
        guard let hook = hooks.sealSync else {
            throw WorkspaceBridgeError.hookUnavailable("sealSync")
        }
        let resolvedWorkspace = try secretVault.resolveSecrets(in: workspace)
        let wsJSON = try resolvedWorkspace.encodeCanonicalJSON(pretty: false)
        let raw = hook(wsJSON, passphrase, deviceLabel, secretsDir)
        guard !raw.resultJSON.isEmpty else {
            throw WorkspaceBridgeError.coreRejected(code: raw.code, message: raw.errorMessage)
        }
        let decoded = try Self.decodeResult(WorkspaceSyncSealResult.self, from: raw.resultJSON)
        try Self.ensureFailClosed(code: raw.code, ok: decoded.ok, errors: decoded.errors, errorMessage: raw.errorMessage)
        return decoded
    }

    public func openSync(
        envelopeJSON: String,
        passphrase: String,
        secretsDir: String = ""
    ) throws -> WorkspaceSyncOpenResult {
        guard !passphrase.isEmpty else { throw WorkspaceBridgeError.emptyPassphrase }
        _ = try WorkspaceSyncEnvelope.decode(from: envelopeJSON)
        guard let hook = hooks.openSync else {
            throw WorkspaceBridgeError.hookUnavailable("openSync")
        }
        let raw = hook(envelopeJSON, passphrase, secretsDir)
        guard !raw.resultJSON.isEmpty else {
            throw WorkspaceBridgeError.coreRejected(code: raw.code, message: raw.errorMessage)
        }
        let decoded = try Self.decodeResult(WorkspaceSyncOpenResult.self, from: raw.resultJSON)
        try Self.ensureFailClosed(code: raw.code, ok: decoded.ok, errors: decoded.errors, errorMessage: raw.errorMessage)
        return decoded
    }

    /// Restores persisted group selections for an active raw KDL config through a live selector hook.
    @discardableResult
    public static func restoreRawConfigSelections(
        rawConfigId: String,
        database: NexusClientDatabase,
        applySelection: @Sendable (_ groupTag: String, _ memberTag: String) async -> Bool
    ) async -> Int {
        let key = WorkspaceStore.rawConfigSelectionsKey(for: rawConfigId)
        guard let raw = try? await database.getHostKV(key),
              let data = raw.data(using: .utf8),
              let selections = try? JSONDecoder().decode([String: String].self, from: data),
              !selections.isEmpty
        else { return 0 }
        var applied = 0
        for (groupTag, memberTag) in selections.sorted(by: { $0.key < $1.key }) {
            if Task.isCancelled { break }
            if await applySelection(groupTag, memberTag) {
                applied += 1
            }
        }
        return applied
    }

    private static func ensureFailClosed(code: Int32, ok: Bool, errors: [String], errorMessage: String) throws {
        if code != 0 && (ok || errors.isEmpty) {
            let msg = errorMessage.isEmpty ? "exit \(code)" : errorMessage
            throw WorkspaceBridgeError.coreRejected(code: code, message: msg)
        }
    }

    public static func isValidFakeIpv6Pool(_ cidr: String) -> Bool {
        WorkspaceSimpleDnsConfig.isValidFakeIpv6Pool(cidr)
    }

    public static func makeCollisionFreeTag(prefix: String, id: String) -> String {
        WorkspaceTagGenerator.makeCollisionFreeTag(prefix: prefix, id: id)
    }

    private static func decodeResult<T: Decodable>(_ type: T.Type, from json: String) throws -> T {
        guard let data = json.data(using: .utf8) else {
            throw WorkspaceBridgeError.invalidJSON("non-UTF8 result")
        }
        do {
            return try JSONDecoder().decode(T.self, from: data)
        } catch {
            throw WorkspaceBridgeError.invalidJSON(error.localizedDescription)
        }
    }
}
