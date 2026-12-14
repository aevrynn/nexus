import Foundation

/// Records a single credential field stripped during plaintext backup export so restore can
/// verify complete re-entry before replacing an existing workspace.
public struct WorkspaceRedactedFieldRecord: Codable, Sendable, Equatable, Hashable, Identifiable {
    public let ownerKind: String
    public let ownerID: String
    public let displayName: String
    public let field: String

    public var id: String { "\(ownerKind):\(ownerID):\(field)" }

    enum CodingKeys: String, CodingKey {
        case ownerKind = "owner_kind"
        case ownerID = "owner_id"
        case displayName = "display_name"
        case field
    }

    public init(ownerKind: String, ownerID: String, displayName: String, field: String) {
        self.ownerKind = ownerKind
        self.ownerID = ownerID
        self.displayName = displayName
        self.field = field
    }
}

/// Plaintext redacted backup envelope carrying the stripped `WorkspaceDocument` alongside the
/// exact list of redacted credential fields (including optional fields like WireGuard peer PSKs,
/// credential-bearing subscription URLs, custom KDL, and raw configs).
public struct WorkspaceRedactedBackup: Codable, Sendable, Equatable {
    public static let currentFormat = "nexus-redacted-backup-v1"

    public let backupFormat: String
    public let schemaVersion: Int
    public let workspace: WorkspaceDocument
    public let redactedFields: [WorkspaceRedactedFieldRecord]

    enum CodingKeys: String, CodingKey {
        case backupFormat = "backup_format"
        case schemaVersion = "schema_version"
        case workspace
        case redactedFields = "redacted_fields"
    }

    public init(
        backupFormat: String = WorkspaceRedactedBackup.currentFormat,
        schemaVersion: Int = WorkspaceDocument.currentSchemaVersion,
        workspace: WorkspaceDocument,
        redactedFields: [WorkspaceRedactedFieldRecord] = []
    ) {
        self.backupFormat = backupFormat
        self.schemaVersion = schemaVersion
        self.workspace = workspace
        self.redactedFields = redactedFields
    }

    public func encodeCanonicalJSON(pretty: Bool = true) throws -> String {
        let enc = JSONEncoder()
        enc.outputFormatting = pretty
            ? [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes]
            : [.sortedKeys, .withoutEscapingSlashes]
        let data = try enc.encode(self)
        guard let text = String(data: data, encoding: .utf8) else {
            throw WorkspaceSchemaError.invalidJSON
        }
        return pretty ? text + "\n" : text
    }

    /// Decodes either a `nexus-redacted-backup-v1` envelope OR a plain canonical Layer 1
    /// `WorkspaceDocument` JSON (schema_version = 2) for backward compatibility.
    public static func decode(from rawJSON: String) throws -> WorkspaceRedactedBackup {
        guard let data = rawJSON.data(using: .utf8) else {
            throw WorkspaceSchemaError.invalidJSON
        }
        if let rootObj = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
           let fmt = rootObj["backup_format"] as? String {
            guard fmt == currentFormat else {
                throw WorkspaceBridgeError.invalidEnvelopeFormat(fmt)
            }
            if let wsObj = rootObj["workspace"] {
                let wsData = try JSONSerialization.data(withJSONObject: wsObj)
                try StrictSchemaVersionScanner.validate(data: wsData, expected: WorkspaceDocument.currentSchemaVersion)
            }
            let decoded = try JSONDecoder().decode(WorkspaceRedactedBackup.self, from: data)
            guard decoded.schemaVersion == WorkspaceDocument.currentSchemaVersion else {
                throw WorkspaceSchemaError.unsupportedSchemaVersion(decoded.schemaVersion)
            }
            return decoded
        }
        let doc = try WorkspaceDocument.decodeCanonicalJSON(rawJSON)
        return WorkspaceRedactedBackup(workspace: doc, redactedFields: [])
    }
}

public extension WorkspaceSecretVault {
    /// Produces a redacted backup envelope capturing the exact set of stripped credential fields
    /// across outbounds (structured + `custom_kdl`), subscriptions (credential-bearing URLs +
    /// sensitive headers), and `raw_configs`.
    static func createRedactedBackup(from doc: WorkspaceDocument) -> WorkspaceRedactedBackup {
        var copy = doc
        var records: [WorkspaceRedactedFieldRecord] = []

        copy.outbounds = copy.outbounds.map { ob in
            var redacted = ob
            visitCredentialFields(in: &redacted) { field, val in
                if !val.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    records.append(WorkspaceRedactedFieldRecord(
                        ownerKind: "outbound",
                        ownerID: ob.id,
                        displayName: ob.displayName,
                        field: field
                    ))
                }
                val = ""
            }
            return redacted
        }

        copy.subscriptions = copy.subscriptions.map { sub in
            var redacted = sub
            if isCredentialBearingURL(redacted.url) || hasAnyKeychainScheme(redacted.url) {
                if !redacted.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    records.append(WorkspaceRedactedFieldRecord(
                        ownerKind: "subscription",
                        ownerID: sub.id,
                        displayName: sub.displayName,
                        field: "url"
                    ))
                }
                redacted.url = ""
            }
            for idx in redacted.moreUrls.indices {
                let candidate = redacted.moreUrls[idx]
                if isCredentialBearingURL(candidate) || hasAnyKeychainScheme(candidate) {
                    if !candidate.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                        records.append(WorkspaceRedactedFieldRecord(
                            ownerKind: "subscription",
                            ownerID: sub.id,
                            displayName: sub.displayName,
                            field: "more_urls.\(idx)"
                        ))
                    }
                    redacted.moreUrls[idx] = ""
                }
            }
            redacted.moreUrls.removeAll { $0.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }

            for key in redacted.requestHeaders.keys.sorted() {
                let val = redacted.requestHeaders[key] ?? ""
                guard isSensitiveHeaderName(key) || hasAnyKeychainScheme(val) else { continue }
                if !val.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    records.append(WorkspaceRedactedFieldRecord(
                        ownerKind: "subscription",
                        ownerID: sub.id,
                        displayName: sub.displayName,
                        field: "header:\(key)"
                    ))
                }
                redacted.requestHeaders[key] = ""
            }
            return redacted
        }

        copy.rawConfigs = copy.rawConfigs.map { rawCfg in
            var redacted = rawCfg
            if !redacted.kdl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                records.append(WorkspaceRedactedFieldRecord(
                    ownerKind: "raw_config",
                    ownerID: rawCfg.id,
                    displayName: rawCfg.displayName,
                    field: "kdl"
                ))
            }
            redacted.kdl = ""
            return redacted
        }

        return WorkspaceRedactedBackup(workspace: copy, redactedFields: records)
    }

    internal static func isRedactedRecordStillUnresolved(
        _ rec: WorkspaceRedactedFieldRecord,
        in doc: WorkspaceDocument
    ) -> Bool {
        switch rec.ownerKind {
        case "outbound":
            guard let ob = doc.outbounds.first(where: { $0.id == rec.ownerID }) else { return false }
            var copy = ob
            var foundEmpty = false
            visitCredentialFields(in: &copy) { field, val in
                if field == rec.field && val.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    foundEmpty = true
                }
            }
            return foundEmpty
        case "subscription":
            guard let sub = doc.subscriptions.first(where: { $0.id == rec.ownerID }) else { return false }
            if rec.field == "url" { return sub.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty }
            if rec.field.hasPrefix("more_urls.") { return true }
            if rec.field.hasPrefix("header:") {
                let headerName = String(rec.field.dropFirst("header:".count))
                return (sub.requestHeaders[headerName] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            }
            return false
        case "raw_config":
            guard let rawCfg = doc.rawConfigs.first(where: { $0.id == rec.ownerID }) else { return false }
            return rawCfg.kdl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
        default:
            return false
        }
    }

    internal static func buildReentryNotices(
        document: WorkspaceDocument,
        unresolvedRecords: inout [WorkspaceRedactedFieldRecord]
    ) -> [WorkspaceCredentialReentryNotice] {
        var seenIDs = Set(unresolvedRecords.map(\.id))

        for ob in document.outbounds {
            if ob.kind == .customKdl {
                if ob.customKdl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    let rec = WorkspaceRedactedFieldRecord(
                        ownerKind: "outbound",
                        ownerID: ob.id,
                        displayName: ob.displayName,
                        field: "custom_kdl"
                    )
                    if seenIDs.insert(rec.id).inserted { unresolvedRecords.append(rec) }
                }
                continue
            }
            for field in detectMissingRequiredCredentials(in: ob) {
                let rec = WorkspaceRedactedFieldRecord(
                    ownerKind: "outbound",
                    ownerID: ob.id,
                    displayName: ob.displayName,
                    field: field
                )
                if seenIDs.insert(rec.id).inserted { unresolvedRecords.append(rec) }
            }
        }

        for sub in document.subscriptions {
            if sub.url.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let rec = WorkspaceRedactedFieldRecord(
                    ownerKind: "subscription",
                    ownerID: sub.id,
                    displayName: sub.displayName,
                    field: "url"
                )
                if seenIDs.insert(rec.id).inserted { unresolvedRecords.append(rec) }
            }
            for key in sub.requestHeaders.keys.sorted() where isSensitiveHeaderName(key) {
                if (sub.requestHeaders[key] ?? "").trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                    let rec = WorkspaceRedactedFieldRecord(
                        ownerKind: "subscription",
                        ownerID: sub.id,
                        displayName: sub.displayName,
                        field: "header:\(key)"
                    )
                    if seenIDs.insert(rec.id).inserted { unresolvedRecords.append(rec) }
                }
            }
        }

        for rawCfg in document.rawConfigs {
            if rawCfg.kdl.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
                let rec = WorkspaceRedactedFieldRecord(
                    ownerKind: "raw_config",
                    ownerID: rawCfg.id,
                    displayName: rawCfg.displayName,
                    field: "kdl"
                )
                if seenIDs.insert(rec.id).inserted { unresolvedRecords.append(rec) }
            }
        }

        var order: [String] = []
        var names: [String: String] = [:]
        var fieldsByOwner: [String: [String]] = [:]
        for rec in unresolvedRecords {
            if fieldsByOwner[rec.ownerID] == nil {
                order.append(rec.ownerID)
                names[rec.ownerID] = rec.displayName
                fieldsByOwner[rec.ownerID] = []
            }
            if fieldsByOwner[rec.ownerID]?.contains(rec.field) != true {
                fieldsByOwner[rec.ownerID]?.append(rec.field)
            }
        }
        return order.map { ownerID in
            WorkspaceCredentialReentryNotice(
                outboundID: ownerID,
                displayName: names[ownerID] ?? ownerID,
                missingFields: fieldsByOwner[ownerID] ?? []
            )
        }
    }

    /// Identifies profiles missing required or paired credentials after redacted backup restore.
    static func detectMissingRequiredCredentials(in outbound: WorkspaceOutbound) -> [String] {
        guard outbound.kind == .protocol,
              let proto = WorkspaceNodeProtocol.fromWire(outbound.node.protocolName)
        else { return [] }
        let n = outbound.node
        let ex = n.extra
        var missing: [String] = []

        if !n.tls.clientCertPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty
            && n.tls.clientKeyPem.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            missing.append("tls.client_key_pem")
        }

        if ex.finalmaskType.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() == "salamander"
            && ex.finalmaskParam.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
            missing.append("extra.finalmask_param")
        }

        switch proto {
        case .vless:
            if n.password.isEmpty && n.username.isEmpty { missing.append("password") }
        case .tuic:
            if n.username.isEmpty { missing.append("username") }
            if n.password.isEmpty { missing.append("password") }
        case .trojan, .anytls, .shadowsocks, .hysteria2, .snell, .shadowtls, .wireguard, .naive, .ssh:
            if n.password.isEmpty { missing.append("password") }
        case .socks5, .http, .masque, .masqueClient:
            if !n.username.isEmpty && n.password.isEmpty { missing.append("password") }
        case .openvpnClient:
            if !n.username.isEmpty && n.password.isEmpty { missing.append("password") }
            let mode = ex.ovpnTlsAuthMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if !mode.isEmpty && mode != "none" && ex.ovpnStaticKeyPem.isEmpty {
                missing.append("extra.ovpn_static_key_pem")
            }
        case .openconnect:
            let hasCookie = !ex.ocCookie.isEmpty
            let hasUserPass = !n.username.isEmpty && !n.password.isEmpty
            let hasMtls = !n.tls.clientCertPem.isEmpty && !n.tls.clientKeyPem.isEmpty
            if !n.username.isEmpty && n.password.isEmpty {
                missing.append("password")
            } else if !hasCookie && !hasUserPass && !hasMtls {
                missing.append("password")
            }
            let tm = ex.ocTokenMode.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            if (tm == "totp" || tm == "hotp") && ex.ocTokenSecret.isEmpty {
                missing.append("extra.oc_token_secret")
            }
        case .tor, .tailscale:
            break
        }
        return missing
    }
}

public extension WorkspaceBackupRestoreResult {
    /// Applies user re-entered plaintext credentials to a pending restore result, rejecting any
    /// injected `keychain://` references and recalculating remaining unresolved fields.
    func applyingReenteredCredentials(
        _ valuesByRecordID: [String: String]
    ) throws -> WorkspaceBackupRestoreResult {
        var nextDoc = document
        var remainingRecords: [WorkspaceRedactedFieldRecord] = []

        for record in unresolvedRedactedFields {
            let rawInput = (valuesByRecordID[record.id] ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
            if WorkspaceSecretVault.hasAnyKeychainScheme(rawInput) || rawInput.lowercased().contains("keychain://") {
                throw WorkspaceSecretError.untrustedKeychainReference(field: "\(record.ownerID).\(record.field)")
            }
            guard !rawInput.isEmpty else {
                remainingRecords.append(record)
                continue
            }
            let applied = Self.applyReenteredValue(rawInput, for: record, into: &nextDoc)
            if !applied {
                remainingRecords.append(record)
            }
        }

        try WorkspaceSecretVault.rejectExternalKeychainReferences(in: nextDoc)
        let notices = WorkspaceSecretVault.buildReentryNotices(
            document: nextDoc,
            unresolvedRecords: &remainingRecords
        )
        return WorkspaceBackupRestoreResult(
            document: nextDoc,
            preservedOutboundIDs: preservedOutboundIDs,
            profilesRequiringCredentialReentry: notices,
            unresolvedRedactedFields: remainingRecords
        )
    }

    private static func applyReenteredValue(
        _ value: String,
        for record: WorkspaceRedactedFieldRecord,
        into doc: inout WorkspaceDocument
    ) -> Bool {
        switch record.ownerKind {
        case "outbound":
            guard let idx = doc.outbounds.firstIndex(where: { $0.id == record.ownerID }) else { return true }
            var ob = doc.outbounds[idx]
            var matched = false
            WorkspaceSecretVault.visitCredentialFields(in: &ob) { field, current in
                if field == record.field {
                    current = value
                    matched = true
                }
            }
            if matched { doc.outbounds[idx] = ob }
            return matched
        case "subscription":
            guard let idx = doc.subscriptions.firstIndex(where: { $0.id == record.ownerID }) else { return true }
            if record.field == "url" {
                let safe = SubscriptionInfoParser.sanitizeSafeURL(value)
                guard !safe.isEmpty else { return false }
                doc.subscriptions[idx].url = safe
                return true
            }
            if record.field.hasPrefix("more_urls.") {
                let safe = SubscriptionInfoParser.sanitizeSafeURL(value)
                guard !safe.isEmpty else { return false }
                doc.subscriptions[idx].moreUrls.append(safe)
                return true
            }
            if record.field.hasPrefix("header:") {
                let headerName = String(record.field.dropFirst("header:".count))
                guard !headerName.isEmpty else { return false }
                doc.subscriptions[idx].requestHeaders[headerName] = value
                return true
            }
            return false
        case "raw_config":
            guard let idx = doc.rawConfigs.firstIndex(where: { $0.id == record.ownerID }),
                  record.field == "kdl"
            else { return true }
            doc.rawConfigs[idx].kdl = value
            return true
        default:
            return false
        }
    }
}
