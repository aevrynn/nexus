import Foundation

/// Externalizes ALL Workspace v2 credentials (node passwords/keys/tokens, WireGuard private/preshared keys,
/// OpenVPN/mTLS keys, OpenConnect cookies/OTP, Snell PSK/userkey, Hy2 Salamander, subscription auth headers)
/// into Apple Keychain using fresh UUID-suffixed, ownership-bound references in SQLite JSON.
public struct WorkspaceSecretVault: Sendable {
    public static let referencePrefix = "keychain://org.nexus.apple.secrets/"
    public static let defaultWorkspaceID = "default"

    internal let backing: any WorkspaceSecretBacking
    public let workspaceID: String

    public init(
        backing: any WorkspaceSecretBacking,
        workspaceID: String = WorkspaceSecretVault.defaultWorkspaceID
    ) {
        self.backing = backing
        self.workspaceID = workspaceID.isEmpty ? Self.defaultWorkspaceID : workspaceID
    }

    public static func live(
        accessGroup: String? = nil,
        workspaceID: String = WorkspaceSecretVault.defaultWorkspaceID
    ) -> WorkspaceSecretVault {
        WorkspaceSecretVault(
            backing: KeychainSecretBacking(accessGroup: accessGroup),
            workspaceID: workspaceID
        )
    }

    /// Derives a stable, path-scoped local workspace identifier for binding Keychain references to one DB.
    public static func workspaceID(forDatabaseURL dbURL: URL) -> String {
        let canonical = dbURL.resolvingSymlinksInPath().standardizedFileURL.path
        return "db_" + String(WorkspaceTagGenerator.sha256Hex(Data(canonical.utf8)).prefix(24))
    }

    public static func hasAnyKeychainScheme(_ value: String) -> Bool {
        value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased().hasPrefix("keychain://")
    }

    public static func isReference(_ value: String) -> Bool {
        value.hasPrefix(referencePrefix) && value.count > referencePrefix.count
    }

    public static func makeReference(account: String) -> String {
        referencePrefix + account
    }

    public static func accountName(from reference: String) -> String? {
        guard isReference(reference) else { return nil }
        return String(reference.dropFirst(referencePrefix.count))
    }

    internal static func workspaceToken(for workspaceID: String) -> String {
        "ws_" + String(WorkspaceTagGenerator.sha256Hex(Data(workspaceID.utf8)).prefix(16))
    }

    internal func makeBoundAccount(
        ownerKind: WorkspaceSecretOwnerKind,
        ownerID: String,
        field: String,
        nonce: String = UUID().uuidString.lowercased()
    ) -> String {
        let wsTok = Self.workspaceToken(for: workspaceID)
        let ownerHex = Self.hexEncode(ownerID)
        return "v2/\(wsTok)/\(ownerKind.rawValue)/\(ownerHex)/\(field)/\(nonce)"
    }

    internal static func parseBoundReference(_ value: String) -> ParsedBoundKeychainRef? {
        guard let account = accountName(from: value) else { return nil }
        let parts = account.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 6,
              parts[0] == "v2",
              !parts[1].isEmpty,
              let ownerKind = WorkspaceSecretOwnerKind(rawValue: parts[2]),
              let ownerID = hexDecode(parts[3]),
              !parts[4].isEmpty,
              !parts[5].isEmpty
        else { return nil }
        return ParsedBoundKeychainRef(
            account: account,
            workspaceToken: parts[1],
            ownerKind: ownerKind,
            ownerID: ownerID,
            field: parts[4],
            nonce: parts[5]
        )
    }

    internal func verifiedBoundAccount(
        from value: String,
        ownerKind: WorkspaceSecretOwnerKind,
        ownerID: String,
        field: String
    ) -> String? {
        guard let parsed = Self.parseBoundReference(value),
              parsed.workspaceToken == Self.workspaceToken(for: workspaceID),
              parsed.ownerKind == ownerKind,
              parsed.ownerID == ownerID,
              parsed.field == field
        else { return nil }
        return parsed.account
    }

    /// Single canonical sensitive header matcher shared by vaulting, migration, and backup redaction.
    public static func isSensitiveHeaderName(_ name: String) -> Bool {
        let lower = name.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard !lower.isEmpty else { return false }
        let exact: Set<String> = [
            "authorization", "proxy-authorization", "cookie", "set-cookie",
            "x-api-key", "api-key", "apikey", "x-auth-token", "x-access-token",
        ]
        if exact.contains(lower) { return true }
        let needles = ["auth", "token", "secret", "password", "passwd", "cookie", "apikey", "api-key", "bearer", "credential"]
        if needles.contains(where: { lower.contains($0) }) { return true }
        return lower.hasSuffix("-key") || lower.hasSuffix("_key") || lower.hasSuffix(".key")
    }

    /// Single canonical credential-field traversal for an outbound (`protocol` structured credentials
    /// AND `custom_kdl` raw KDL payloads), used by vaulting, resolution, migration, and backup redaction.
    internal static func visitCredentialFields(
        in outbound: inout WorkspaceOutbound,
        _ body: (_ field: String, _ value: inout String) throws -> Void
    ) rethrows {
        if outbound.kind == .customKdl || !outbound.customKdl.isEmpty {
            try body("custom_kdl", &outbound.customKdl)
        }
        guard outbound.kind == .protocol else { return }
        let proto = outbound.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        try body("password", &outbound.node.password)
        if proto == "vless" || proto == "tuic" {
            try body("username", &outbound.node.username)
        }
        try body("tls.client_key_pem", &outbound.node.tls.clientKeyPem)
        try body("extra.ovpn_static_key_pem", &outbound.node.extra.ovpnStaticKeyPem)
        try body("extra.wg_preshared_key", &outbound.node.extra.wgPresharedKey)
        for idx in outbound.node.extra.wgPeers.indices {
            try body("extra.wg_peers.\(idx).preshared_key", &outbound.node.extra.wgPeers[idx].presharedKey)
        }
        try body("extra.ts_auth_key", &outbound.node.extra.tsAuthKey)
        try body("extra.nb_setup_key", &outbound.node.extra.nbSetupKey)
        try body("extra.oc_cookie", &outbound.node.extra.ocCookie)
        try body("extra.oc_token_secret", &outbound.node.extra.ocTokenSecret)
        try body("extra.snell_userkey", &outbound.node.extra.snellUserKey)
        try body("extra.hy2_salamander_password", &outbound.node.extra.hy2SalamanderPassword)
        try body("extra.ssh_private_key_passphrase", &outbound.node.extra.sshPrivateKeyPassphrase)
        let fmType = outbound.node.extra.finalmaskType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if fmType == "salamander" || Self.hasAnyKeychainScheme(outbound.node.extra.finalmaskParam) {
            try body("extra.finalmask_param", &outbound.node.extra.finalmaskParam)
        }
    }

    /// Single canonical credential-field traversal for a subscription's credential-bearing URLs
    /// (userinfo/query tokens) and sensitive auth headers.
    internal static func visitCredentialFields(
        in subscription: inout WorkspaceSubscriptionItem,
        _ body: (_ field: String, _ value: inout String) throws -> Void
    ) rethrows {
        if isCredentialBearingURL(subscription.url) || hasAnyKeychainScheme(subscription.url) {
            try body("url", &subscription.url)
        }
        for idx in subscription.moreUrls.indices {
            let candidate = subscription.moreUrls[idx]
            if isCredentialBearingURL(candidate) || hasAnyKeychainScheme(candidate) {
                try body("more_urls.\(idx)", &subscription.moreUrls[idx])
            }
        }
        let keys = subscription.requestHeaders.keys.sorted()
        for key in keys {
            var val = subscription.requestHeaders[key] ?? ""
            guard isSensitiveHeaderName(key) || hasAnyKeychainScheme(val) else { continue }
            let field = "header.\(hexEncode(key.lowercased()))"
            try body(field, &val)
            subscription.requestHeaders[key] = val
        }
    }

    /// Single canonical credential-field traversal for a raw KDL configuration (`raw_configs[]`).
    internal static func visitCredentialFields(
        in rawConfig: inout WorkspaceRawConfig,
        _ body: (_ field: String, _ value: inout String) throws -> Void
    ) rethrows {
        try body("kdl", &rawConfig.kdl)
    }

    internal func stageSingleField(
        _ current: inout String,
        ownerKind: WorkspaceSecretOwnerKind,
        ownerID: String,
        field: String,
        staged: inout [String],
        referenced: inout Set<String>
    ) throws {
        guard !current.isEmpty else { return }
        if Self.hasAnyKeychainScheme(current) {
            guard let existingAccount = verifiedBoundAccount(
                from: current,
                ownerKind: ownerKind,
                ownerID: ownerID,
                field: field
            ) else {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ownerID).\(field)")
            }
            guard backing.loadSecret(account: existingAccount) != nil else {
                throw WorkspaceSecretError.keychainSecretMissing(account: existingAccount, field: "\(ownerID).\(field)")
            }
            referenced.insert(existingAccount)
            return
        }
        let freshAccount = makeBoundAccount(ownerKind: ownerKind, ownerID: ownerID, field: field)
        guard backing.saveSecret(current, account: freshAccount) else {
            throw WorkspaceSecretError.keychainStoreFailed(account: freshAccount)
        }
        staged.append(freshAccount)
        referenced.insert(freshAccount)
        current = Self.makeReference(account: freshAccount)
    }

    /// Stages plaintext secrets under FRESH UUID-suffixed Keychain accounts without touching any
    /// previously committed items. Validates ownership and backing presence of any existing refs.
    public func stageSecrets(
        in outbound: WorkspaceOutbound
    ) throws -> (outbound: WorkspaceOutbound, stagedAccounts: [String], referencedAccounts: Set<String>) {
        var copy = outbound
        var staged: [String] = []
        var referenced: Set<String> = []
        let outboundID = copy.id

        do {
            try Self.visitCredentialFields(in: &copy) { field, current in
                try stageSingleField(
                    &current,
                    ownerKind: .outbound,
                    ownerID: outboundID,
                    field: field,
                    staged: &staged,
                    referenced: &referenced
                )
            }
            return (copy, staged, referenced)
        } catch {
            deleteAccounts(staged)
            throw error
        }
    }

    public func stageSecrets(
        in doc: WorkspaceDocument
    ) throws -> (document: WorkspaceDocument, stagedAccounts: [String], referencedAccounts: Set<String>) {
        var copy = doc
        var allStaged: [String] = []
        var allReferenced: Set<String> = []
        do {
            for idx in copy.outbounds.indices {
                let res = try stageSecrets(in: copy.outbounds[idx])
                copy.outbounds[idx] = res.outbound
                allStaged.append(contentsOf: res.stagedAccounts)
                allReferenced.formUnion(res.referencedAccounts)
            }
            for idx in copy.subscriptions.indices {
                var sub = copy.subscriptions[idx]
                let subID = sub.id
                try Self.visitCredentialFields(in: &sub) { field, current in
                    try stageSingleField(
                        &current,
                        ownerKind: .subscription,
                        ownerID: subID,
                        field: field,
                        staged: &allStaged,
                        referenced: &allReferenced
                    )
                }
                copy.subscriptions[idx] = sub
            }
            for idx in copy.rawConfigs.indices {
                var rawCfg = copy.rawConfigs[idx]
                let rawID = rawCfg.id
                try Self.visitCredentialFields(in: &rawCfg) { field, current in
                    try stageSingleField(
                        &current,
                        ownerKind: .rawConfig,
                        ownerID: rawID,
                        field: field,
                        staged: &allStaged,
                        referenced: &allReferenced
                    )
                }
                copy.rawConfigs[idx] = rawCfg
            }
            return (copy, allStaged, allReferenced)
        } catch {
            deleteAccounts(allStaged)
            throw error
        }
    }

    public func externalizeSecretsTrackingNewAccounts(
        in outbound: WorkspaceOutbound
    ) throws -> (outbound: WorkspaceOutbound, writtenAccounts: [String]) {
        let res = try stageSecrets(in: outbound)
        return (res.outbound, res.stagedAccounts)
    }

    public func externalizeSecrets(in outbound: WorkspaceOutbound) throws -> WorkspaceOutbound {
        try stageSecrets(in: outbound).outbound
    }

    public func externalizeSecretsTrackingNewAccounts(
        in doc: WorkspaceDocument
    ) throws -> (document: WorkspaceDocument, writtenAccounts: [String]) {
        let res = try stageSecrets(in: doc)
        return (res.document, res.stagedAccounts)
    }

    public func externalizeSecrets(in doc: WorkspaceDocument) throws -> WorkspaceDocument {
        try stageSecrets(in: doc).document
    }

    /// Resolves bound Keychain references back to plaintext strictly in memory.
    /// Throws if any reference fails ownership validation or cannot be loaded from Keychain
    /// so literal `keychain://...` strings can NEVER be passed to Core.
    public func resolveSecrets(in outbound: WorkspaceOutbound) throws -> WorkspaceOutbound {
        var copy = outbound
        let outboundID = copy.id
        try Self.visitCredentialFields(in: &copy) { field, current in
            try resolveSingleField(&current, ownerKind: .outbound, ownerID: outboundID, field: field)
        }
        return copy
    }

    public func resolveSecrets(in rawConfig: WorkspaceRawConfig) throws -> WorkspaceRawConfig {
        var copy = rawConfig
        let rawID = copy.id
        try Self.visitCredentialFields(in: &copy) { field, current in
            try resolveSingleField(&current, ownerKind: .rawConfig, ownerID: rawID, field: field)
        }
        return copy
    }

    public func resolveSecrets(in doc: WorkspaceDocument) throws -> WorkspaceDocument {
        var copy = doc
        copy.outbounds = try copy.outbounds.map { try resolveSecrets(in: $0) }
        for idx in copy.subscriptions.indices {
            var sub = copy.subscriptions[idx]
            let subID = sub.id
            try Self.visitCredentialFields(in: &sub) { field, current in
                try resolveSingleField(&current, ownerKind: .subscription, ownerID: subID, field: field)
            }
            copy.subscriptions[idx] = sub
        }
        copy.rawConfigs = try copy.rawConfigs.map { try resolveSecrets(in: $0) }
        return copy
    }

    private func resolveSingleField(
        _ current: inout String,
        ownerKind: WorkspaceSecretOwnerKind,
        ownerID: String,
        field: String
    ) throws {
        guard Self.hasAnyKeychainScheme(current) else { return }
        guard let account = verifiedBoundAccount(
            from: current,
            ownerKind: ownerKind,
            ownerID: ownerID,
            field: field
        ) else {
            throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ownerID).\(field)")
        }
        guard let secret = backing.loadSecret(account: account), !secret.isEmpty else {
            throw WorkspaceSecretError.keychainSecretMissing(account: account, field: "\(ownerID).\(field)")
        }
        current = secret
    }

    public func hasPlaintextSecrets(in doc: WorkspaceDocument) -> Bool {
        for ob in doc.outbounds {
            var copy = ob
            var found = false
            Self.visitCredentialFields(in: &copy) { _, val in
                if !val.isEmpty && !Self.hasAnyKeychainScheme(val) { found = true }
            }
            if found { return true }
        }
        for sub in doc.subscriptions {
            var copy = sub
            var found = false
            Self.visitCredentialFields(in: &copy) { _, val in
                if !val.isEmpty && !Self.hasAnyKeychainScheme(val) { found = true }
            }
            if found { return true }
        }
        for rawCfg in doc.rawConfigs {
            var copy = rawCfg
            var found = false
            Self.visitCredentialFields(in: &copy) { _, val in
                if !val.isEmpty && !Self.hasAnyKeychainScheme(val) { found = true }
            }
            if found { return true }
        }
        return false
    }

    public func referencedAccounts(in outbound: WorkspaceOutbound) -> Set<String> {
        var copy = outbound
        let oid = outbound.id
        var out: Set<String> = []
        Self.visitCredentialFields(in: &copy) { field, val in
            if let acc = verifiedBoundAccount(from: val, ownerKind: .outbound, ownerID: oid, field: field) {
                out.insert(acc)
            }
        }
        return out
    }

    public func referencedAccounts(in doc: WorkspaceDocument) -> Set<String> {
        var out: Set<String> = []
        for ob in doc.outbounds {
            out.formUnion(referencedAccounts(in: ob))
        }
        for sub in doc.subscriptions {
            var copy = sub
            let sid = sub.id
            Self.visitCredentialFields(in: &copy) { field, val in
                if let acc = verifiedBoundAccount(from: val, ownerKind: .subscription, ownerID: sid, field: field) {
                    out.insert(acc)
                }
            }
        }
        for rawCfg in doc.rawConfigs {
            var copy = rawCfg
            let rid = rawCfg.id
            Self.visitCredentialFields(in: &copy) { field, val in
                if let acc = verifiedBoundAccount(from: val, ownerKind: .rawConfig, ownerID: rid, field: field) {
                    out.insert(acc)
                }
            }
        }
        return out
    }

    public func deleteAccounts(_ accounts: [String]) {
        for account in accounts {
            backing.deleteSecret(account: account)
        }
    }

    public func deleteAccounts(_ accounts: Set<String>) {
        for account in accounts {
            backing.deleteSecret(account: account)
        }
    }

    /// Strips ALL sensitive credentials, credential-bearing subscription URLs, raw KDL payloads,
    /// and ALL Keychain references so plaintext clipboard Export Backup never leaks secrets or local refs.
    public static func redactSensitiveSecrets(in doc: WorkspaceDocument) -> WorkspaceDocument {
        var copy = doc
        copy.outbounds = copy.outbounds.map { ob in
            var redacted = ob
            visitCredentialFields(in: &redacted) { _, val in val = "" }
            return redacted
        }
        copy.subscriptions = copy.subscriptions.map { sub in
            var redacted = sub
            visitCredentialFields(in: &redacted) { _, val in val = "" }
            redacted.moreUrls.removeAll { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            return redacted
        }
        copy.rawConfigs = copy.rawConfigs.map { rawCfg in
            var redacted = rawCfg
            visitCredentialFields(in: &redacted) { _, val in val = "" }
            return redacted
        }
        return copy
    }
}
