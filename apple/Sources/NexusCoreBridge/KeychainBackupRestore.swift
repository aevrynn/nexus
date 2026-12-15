import Foundation

/// Describes an entity restored from a redacted backup that requires user credential re-entry.
public struct WorkspaceCredentialReentryNotice: Sendable, Equatable {
    public let outboundID: String
    public let displayName: String
    public let missingFields: [String]

    public init(outboundID: String, displayName: String, missingFields: [String]) {
        self.outboundID = outboundID
        self.displayName = displayName
        self.missingFields = missingFields
    }
}

/// Result of preparing a backup JSON document for restore against the local workspace and Keychain vault.
public struct WorkspaceBackupRestoreResult: Sendable, Equatable {
    public let document: WorkspaceDocument
    public let preservedOutboundIDs: [String]
    public let profilesRequiringCredentialReentry: [WorkspaceCredentialReentryNotice]
    public let unresolvedRedactedFields: [WorkspaceRedactedFieldRecord]

    public var requiresCredentialReentry: Bool {
        !unresolvedRedactedFields.isEmpty || !profilesRequiringCredentialReentry.isEmpty
    }

    public init(
        document: WorkspaceDocument,
        preservedOutboundIDs: [String] = [],
        profilesRequiringCredentialReentry: [WorkspaceCredentialReentryNotice] = [],
        unresolvedRedactedFields: [WorkspaceRedactedFieldRecord] = []
    ) {
        self.document = document
        self.preservedOutboundIDs = preservedOutboundIDs
        self.profilesRequiringCredentialReentry = profilesRequiringCredentialReentry
        self.unresolvedRedactedFields = unresolvedRedactedFields
    }
}

public extension WorkspaceSecretVault {
    /// Rejects any external/untrusted `keychain://` references anywhere in an imported backup document.
    static func rejectExternalKeychainReferences(in doc: WorkspaceDocument) throws {
        for ob in doc.outbounds {
            var copy = ob
            try visitCredentialFields(in: &copy) { field, val in
                if hasAnyKeychainScheme(val) {
                    throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).\(field)")
                }
            }
            if hasAnyKeychainScheme(ob.node.username) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).username")
            }
            if hasAnyKeychainScheme(ob.node.tls.caPem) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).tls.ca_pem")
            }
            if hasAnyKeychainScheme(ob.node.tls.clientCertPem) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).tls.client_cert_pem")
            }
            if hasAnyKeychainScheme(ob.node.extra.finalmaskParam) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).extra.finalmask_param")
            }
            if ob.customKdl.lowercased().contains("keychain://") {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(ob.id).custom_kdl")
            }
        }
        for sub in doc.subscriptions {
            if hasAnyKeychainScheme(sub.url) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(sub.id).url")
            }
            for (idx, u) in sub.moreUrls.enumerated() where hasAnyKeychainScheme(u) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(sub.id).more_urls[\(idx)]")
            }
            for (k, v) in sub.requestHeaders where hasAnyKeychainScheme(v) {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(sub.id).request_headers[\(k)]")
            }
        }
        for rawCfg in doc.rawConfigs {
            if hasAnyKeychainScheme(rawCfg.kdl) || rawCfg.kdl.lowercased().contains("keychain://") {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(rawCfg.id).kdl")
            }
        }
    }

    /// Convenience overload accepting a decoded `WorkspaceRedactedBackup` envelope.
    func prepareBackupRestore(
        backup: WorkspaceRedactedBackup,
        existing: WorkspaceDocument
    ) throws -> WorkspaceBackupRestoreResult {
        try prepareBackupRestore(
            incoming: backup.workspace,
            existing: existing,
            redactedFields: backup.redactedFields
        )
    }

    /// Prepares a decoded backup document for restore:
    /// 1. Rejects ANY external/untrusted `keychain://` references in `incoming`.
    /// 2. Normalizes orphaned `raw_config:<missing-id>` active modes to `"workspace"`.
    /// 3. Preserves verified local Keychain refs ONLY when TLS trust identity AND ALL credential
    ///    destinations match the existing local entity identically.
    /// 4. Tracks every unresolved redacted field (including WireGuard peer PSKs, credential-bearing
    ///    subscription URLs, `custom_kdl`, and `raw_configs`) so incomplete restores are blocked
    ///    until explicit user credential re-entry.
    func prepareBackupRestore(
        incoming: WorkspaceDocument,
        existing: WorkspaceDocument,
        redactedFields: [WorkspaceRedactedFieldRecord] = []
    ) throws -> WorkspaceBackupRestoreResult {
        try Self.rejectExternalKeychainReferences(in: incoming)

        var merged = incoming.normalizedForRestore()
        let existingOutboundsByID = Dictionary(existing.outbounds.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })
        let existingSubsByID = Dictionary(existing.subscriptions.map { ($0.id, $0) }, uniquingKeysWith: { _, last in last })

        var preservedOutboundIDs: [String] = []
        var restoredRecordKeys: Set<String> = []

        for idx in merged.outbounds.indices {
            var candidate = merged.outbounds[idx]
            guard candidate.kind == .protocol else { continue }
            var preservedAnyForOutbound = false

            if let local = existingOutboundsByID[candidate.id],
               Self.isVerifiedLocalProfileMatch(incoming: candidate, local: local) {
                let localRefMap = verifiedLocalFieldRefs(for: local)
                let candidateID = candidate.id
                Self.visitCredentialFields(in: &candidate) { field, val in
                    guard !field.hasPrefix("extra.wg_peers."), val.isEmpty, let localRef = localRefMap[field] else { return }
                    val = localRef
                    preservedAnyForOutbound = true
                    restoredRecordKeys.insert("outbound:\(candidateID):\(field)")
                }
                for peerIdx in candidate.node.extra.wgPeers.indices {
                    guard candidate.node.extra.wgPeers[peerIdx].presharedKey.isEmpty else { continue }
                    let peer = candidate.node.extra.wgPeers[peerIdx]
                    if let localPeerIdx = local.node.extra.wgPeers.firstIndex(where: {
                        Self.normalizeHost($0.server) == Self.normalizeHost(peer.server)
                            && $0.port == peer.port
                            && $0.publicKey.trimmingCharacters(in: .whitespacesAndNewlines)
                                == peer.publicKey.trimmingCharacters(in: .whitespacesAndNewlines)
                    }) {
                        let localField = "extra.wg_peers.\(localPeerIdx).preshared_key"
                        let targetField = "extra.wg_peers.\(peerIdx).preshared_key"
                        if localPeerIdx == peerIdx, let ref = localRefMap[targetField] {
                            candidate.node.extra.wgPeers[peerIdx].presharedKey = ref
                            preservedAnyForOutbound = true
                            restoredRecordKeys.insert("outbound:\(candidate.id):\(targetField)")
                        } else if let ref = localRefMap[localField],
                                  let acc = Self.accountName(from: ref),
                                  let secret = backing.loadSecret(account: acc), !secret.isEmpty {
                            candidate.node.extra.wgPeers[peerIdx].presharedKey = secret
                            preservedAnyForOutbound = true
                            restoredRecordKeys.insert("outbound:\(candidate.id):\(targetField)")
                        }
                    }
                }
            }

            merged.outbounds[idx] = candidate
            if preservedAnyForOutbound {
                preservedOutboundIDs.append(candidate.id)
            }
        }

        for idx in merged.subscriptions.indices {
            var candidate = merged.subscriptions[idx]
            if let local = existingSubsByID[candidate.id],
               isVerifiedLocalSubscriptionMatch(incoming: candidate, local: local) {
                let localRefMap = verifiedLocalHeaderRefs(for: local)
                for key in candidate.requestHeaders.keys.sorted() {
                    let current = candidate.requestHeaders[key] ?? ""
                    guard current.isEmpty, Self.isSensitiveHeaderName(key) else { continue }
                    let fieldKey = "header.\(Self.hexEncode(key.lowercased()))"
                    if let localRef = localRefMap[fieldKey] {
                        candidate.requestHeaders[key] = localRef
                        restoredRecordKeys.insert("subscription:\(candidate.id):header:\(key)")
                    }
                }
            }
            merged.subscriptions[idx] = candidate
        }

        var unresolvedRecords: [WorkspaceRedactedFieldRecord] = []
        var seenRecordIDs: Set<String> = []
        for rec in redactedFields {
            guard !restoredRecordKeys.contains(rec.id) else { continue }
            guard Self.isRedactedRecordStillUnresolved(rec, in: merged) else { continue }
            if seenRecordIDs.insert(rec.id).inserted {
                unresolvedRecords.append(rec)
            }
        }

        let notices = Self.buildReentryNotices(document: merged, unresolvedRecords: &unresolvedRecords)

        return WorkspaceBackupRestoreResult(
            document: merged,
            preservedOutboundIDs: preservedOutboundIDs,
            profilesRequiringCredentialReentry: notices,
            unresolvedRedactedFields: unresolvedRecords
        )
    }

    private func verifiedLocalFieldRefs(for outbound: WorkspaceOutbound) -> [String: String] {
        var copy = outbound
        let oid = outbound.id
        var map: [String: String] = [:]
        Self.visitCredentialFields(in: &copy) { field, val in
            guard let acc = verifiedBoundAccount(from: val, ownerKind: .outbound, ownerID: oid, field: field),
                  let secret = backing.loadSecret(account: acc), !secret.isEmpty
            else { return }
            map[field] = val
        }
        return map
    }

    private func verifiedLocalHeaderRefs(for sub: WorkspaceSubscriptionItem) -> [String: String] {
        var copy = sub
        let sid = sub.id
        var map: [String: String] = [:]
        Self.visitCredentialFields(in: &copy) { field, val in
            guard field.hasPrefix("header."),
                  let acc = verifiedBoundAccount(from: val, ownerKind: .subscription, ownerID: sid, field: field),
                  let secret = backing.loadSecret(account: acc), !secret.isEmpty
            else { return }
            map[field] = val
        }
        return map
    }

    private func resolveLocalSubscriptionURL(_ value: String, subID: String, field: String) -> String? {
        if Self.hasAnyKeychainScheme(value) {
            guard let acc = verifiedBoundAccount(from: value, ownerKind: .subscription, ownerID: subID, field: field),
                  let secret = backing.loadSecret(account: acc), !secret.isEmpty
            else { return nil }
            return secret.trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Requires matching primary URL, ALL secondary `more_urls`, and `default_detour_target`
    /// before copying local subscription auth header Keychain references.
    private func isVerifiedLocalSubscriptionMatch(
        incoming: WorkspaceSubscriptionItem,
        local: WorkspaceSubscriptionItem
    ) -> Bool {
        let inURL = incoming.url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !inURL.isEmpty,
              let localURL = resolveLocalSubscriptionURL(local.url, subID: local.id, field: "url"),
              inURL == localURL
        else { return false }

        let inMore = incoming.moreUrls.map { $0.trimmingCharacters(in: .whitespacesAndNewlines) }
        guard inMore.count == local.moreUrls.count else { return false }
        var localMore: [String] = []
        localMore.reserveCapacity(local.moreUrls.count)
        for (idx, u) in local.moreUrls.enumerated() {
            guard let resolved = resolveLocalSubscriptionURL(u, subID: local.id, field: "more_urls.\(idx)") else {
                return false
            }
            localMore.append(resolved)
        }
        guard inMore == localMore else { return false }
        return incoming.defaultDetourTarget.trimmingCharacters(in: .whitespacesAndNewlines)
            == local.defaultDetourTarget.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    /// Ensures a redacted backup can ONLY reuse local Keychain credentials when TLS trust settings
    /// AND ALL credential destinations match the existing local profile identically.
    private static func isVerifiedLocalProfileMatch(
        incoming: WorkspaceOutbound,
        local: WorkspaceOutbound
    ) -> Bool {
        guard incoming.id == local.id, incoming.kind == .protocol, local.kind == .protocol else {
            return false
        }
        let inProto = WorkspaceNodeProtocol.fromWire(incoming.node.protocolName)?.rawValue
            ?? incoming.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        let locProto = WorkspaceNodeProtocol.fromWire(local.node.protocolName)?.rawValue
            ?? local.node.protocolName.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard inProto == locProto,
              normalizeHost(incoming.node.server) == normalizeHost(local.node.server),
              incoming.node.port == local.node.port,
              trim(incoming.detourTarget) == trim(local.detourTarget)
        else { return false }

        if inProto == "vless" || inProto == "tuic" {
            if !incoming.node.username.isEmpty && incoming.node.username != local.node.username { return false }
        } else if incoming.node.username != local.node.username {
            return false
        }

        guard isVerifiedLocalTlsMatch(incoming: incoming.node.tls, local: local.node.tls),
              isVerifiedLocalTransportMatch(incoming: incoming.node.transport, local: local.node.transport)
        else { return false }

        let inEx = incoming.node.extra
        let locEx = local.node.extra
        guard trim(inEx.wgPeerPublicKey) == trim(locEx.wgPeerPublicKey),
              trim(inEx.tsControlUrl) == trim(locEx.tsControlUrl),
              normalizeHost(inEx.masqueAuthority) == normalizeHost(locEx.masqueAuthority),
              trim(inEx.masqueRemotePublicKey) == trim(locEx.masqueRemotePublicKey),
              trim(inEx.masquePath) == trim(locEx.masquePath),
              normalizeEndpoints(inEx.ovpnRemotes) == normalizeEndpoints(locEx.ovpnRemotes),
              normalizePins(inEx.sshHostKeySha256) == normalizePins(locEx.sshHostKeySha256),
              canonicalWgPeerIdentities(inEx.wgPeers) == canonicalWgPeerIdentities(locEx.wgPeers)
        else { return false }

        return true
    }

    private static func isVerifiedLocalTlsMatch(
        incoming: WorkspaceTlsConfig,
        local: WorkspaceTlsConfig
    ) -> Bool {
        incoming.enabled == local.enabled
            && normalizeHost(incoming.sni) == normalizeHost(local.sni)
            && normalizePem(incoming.caPem) == normalizePem(local.caPem)
            && normalizePins(incoming.certSha256) == normalizePins(local.certSha256)
            && normalizeList(incoming.alpn) == normalizeList(local.alpn)
            && trim(incoming.realityPublicKey) == trim(local.realityPublicKey)
            && trim(incoming.realityShortId) == trim(local.realityShortId)
            && trim(incoming.realityMldsa65Verify) == trim(local.realityMldsa65Verify)
            && trim(incoming.echMode).lowercased() == trim(local.echMode).lowercased()
            && trim(incoming.echConfig) == trim(local.echConfig)
            && normalizeHost(incoming.echQueryServerName) == normalizeHost(local.echQueryServerName)
            && normalizePem(incoming.clientCertPem) == normalizePem(local.clientCertPem)
    }

    private static func isVerifiedLocalTransportMatch(
        incoming: WorkspaceTransportConfig,
        local: WorkspaceTransportConfig
    ) -> Bool {
        WorkspaceTransportConfig.normalizeType(incoming.type) == WorkspaceTransportConfig.normalizeType(local.type)
            && normalizeHost(incoming.host) == normalizeHost(local.host)
            && incoming.path == local.path
            && incoming.serviceName == local.serviceName
            && normalizeHost(incoming.authority) == normalizeHost(local.authority)
    }

    private static func canonicalWgPeerIdentities(_ peers: [WorkspaceWireGuardPeer]) -> [String] {
        peers.map { "\(normalizeHost($0.server))|\($0.port)|\(trim($0.publicKey))" }.sorted()
    }

    private static func normalizeEndpoints(_ items: [String]) -> [String] {
        items.map { trim($0).lowercased() }
    }

    private static func normalizePins(_ items: [String]) -> [String] {
        items.map { trim($0).lowercased() }.sorted()
    }

    private static func normalizeList(_ items: [String]) -> [String] {
        items.map { trim($0) }
    }

    private static func normalizePem(_ pem: String) -> String {
        pem.replacingOccurrences(of: "\r\n", with: "\n")
            .replacingOccurrences(of: "\r", with: "\n")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func trim(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private static func normalizeHost(_ host: String) -> String {
        host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }
}
