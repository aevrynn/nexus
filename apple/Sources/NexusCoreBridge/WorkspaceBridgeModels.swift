import Foundation

public enum WorkspaceBridgeError: Error, LocalizedError, Equatable, Sendable {
    case hookUnavailable(String)
    case emptyPassphrase
    case emptySelection
    case rawConfigNotShareable(String)
    case invalidShareURI(String)
    case invalidEnvelopeFormat(String)
    case invalidJSON(String)
    case coreRejected(code: Int32, message: String)

    public var errorDescription: String? {
        switch self {
        case .hookUnavailable: return "工作区组件缺失或版本不匹配，请重新安装应用"
        case .emptyPassphrase: return "同步口令为空"
        case .emptySelection: return "未选择导出项"
        case .rawConfigNotShareable: return "原始配置不支持分享"
        case .invalidShareURI(let reason): return reason.isEmpty ? "分享链接无效" : "分享链接无效：\(reason)"
        case .invalidEnvelopeFormat: return "格式不支持"
        case .invalidJSON: return "配置解析失败"
        case .coreRejected: return "配置应用失败"
        }
    }
}

public struct WorkspaceDiagnostic: Codable, Sendable, Equatable {
    public let code: String
    public let entityId: String
    public let message: String

    enum CodingKeys: String, CodingKey {
        case code, message
        case entityId = "entity_id"
    }

    public init(code: String, entityId: String = "", message: String = "") {
        self.code = code
        self.entityId = entityId
        self.message = message
    }
}

public struct WorkspaceComposeResult: Codable, Sendable, Equatable {
    public let ok: Bool
    public let activeTag: String
    public let selectorTag: String
    public let selectorMembers: [String]
    public let emittedOutboundTags: [String]
    public let omittedGroupIds: [String]
    public let quarantinedRuleIds: [String]
    public let diagnostics: [WorkspaceDiagnostic]
    public let warnings: [String]
    public let errors: [String]
    public let secretFiles: [String]
    public let kdl: String

    enum CodingKeys: String, CodingKey {
        case ok, diagnostics, warnings, errors, kdl
        case activeTag = "active_tag"
        case selectorTag = "selector_tag"
        case selectorMembers = "selector_members"
        case emittedOutboundTags = "emitted_outbound_tags"
        case omittedGroupIds = "omitted_group_ids"
        case quarantinedRuleIds = "quarantined_rule_ids"
        case secretFiles = "secret_files"
    }

    public init(
        ok: Bool,
        activeTag: String = "",
        selectorTag: String = "proxy",
        selectorMembers: [String] = [],
        emittedOutboundTags: [String] = [],
        omittedGroupIds: [String] = [],
        quarantinedRuleIds: [String] = [],
        diagnostics: [WorkspaceDiagnostic] = [],
        warnings: [String] = [],
        errors: [String] = [],
        secretFiles: [String] = [],
        kdl: String = ""
    ) {
        self.ok = ok
        self.activeTag = activeTag
        self.selectorTag = selectorTag
        self.selectorMembers = selectorMembers
        self.emittedOutboundTags = emittedOutboundTags
        self.omittedGroupIds = omittedGroupIds
        self.quarantinedRuleIds = quarantinedRuleIds
        self.diagnostics = diagnostics
        self.warnings = warnings
        self.errors = errors
        self.secretFiles = secretFiles
        self.kdl = kdl
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.activeTag = try c.decodeIfPresent(String.self, forKey: .activeTag) ?? ""
        self.selectorTag = try c.decodeIfPresent(String.self, forKey: .selectorTag) ?? "proxy"
        self.selectorMembers = try c.decodeIfPresent([String].self, forKey: .selectorMembers) ?? []
        self.emittedOutboundTags = try c.decodeIfPresent([String].self, forKey: .emittedOutboundTags) ?? []
        self.omittedGroupIds = try c.decodeIfPresent([String].self, forKey: .omittedGroupIds) ?? []
        self.quarantinedRuleIds = try c.decodeIfPresent([String].self, forKey: .quarantinedRuleIds) ?? []
        self.diagnostics = try c.decodeIfPresent([WorkspaceDiagnostic].self, forKey: .diagnostics) ?? []
        self.warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
        self.errors = try c.decodeIfPresent([String].self, forKey: .errors) ?? []
        self.secretFiles = try c.decodeIfPresent([String].self, forKey: .secretFiles) ?? []
        self.kdl = try c.decodeIfPresent(String.self, forKey: .kdl) ?? ""
    }
}

public struct WorkspaceRefreshResult: Codable, Sendable, Equatable {
    public let ok: Bool
    public let matchedNodes: Int
    public let addedNodes: Int
    public let removedNodes: Int
    public let matchedGroups: Int
    public let addedGroups: Int
    public let removedGroups: Int
    public let removedOutboundIds: [String]
    public let emptyGroupIds: [String]
    public let brokenDetourIds: [String]
    public let quarantinedRuleIds: [String]
    public let diagnostics: [WorkspaceDiagnostic]
    public let warnings: [String]
    public let errors: [String]
    public let workspaceJSON: String

    enum CodingKeys: String, CodingKey {
        case ok, diagnostics, warnings, errors
        case matchedNodes = "matched_nodes"
        case addedNodes = "added_nodes"
        case removedNodes = "removed_nodes"
        case matchedGroups = "matched_groups"
        case addedGroups = "added_groups"
        case removedGroups = "removed_groups"
        case removedOutboundIds = "removed_outbound_ids"
        case emptyGroupIds = "empty_group_ids"
        case brokenDetourIds = "broken_detour_ids"
        case quarantinedRuleIds = "quarantined_rule_ids"
        case workspaceJSON = "workspace_json"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.matchedNodes = try c.decodeIfPresent(Int.self, forKey: .matchedNodes) ?? 0
        self.addedNodes = try c.decodeIfPresent(Int.self, forKey: .addedNodes) ?? 0
        self.removedNodes = try c.decodeIfPresent(Int.self, forKey: .removedNodes) ?? 0
        self.matchedGroups = try c.decodeIfPresent(Int.self, forKey: .matchedGroups) ?? 0
        self.addedGroups = try c.decodeIfPresent(Int.self, forKey: .addedGroups) ?? 0
        self.removedGroups = try c.decodeIfPresent(Int.self, forKey: .removedGroups) ?? 0
        self.removedOutboundIds = try c.decodeIfPresent([String].self, forKey: .removedOutboundIds) ?? []
        self.emptyGroupIds = try c.decodeIfPresent([String].self, forKey: .emptyGroupIds) ?? []
        self.brokenDetourIds = try c.decodeIfPresent([String].self, forKey: .brokenDetourIds) ?? []
        self.quarantinedRuleIds = try c.decodeIfPresent([String].self, forKey: .quarantinedRuleIds) ?? []
        self.diagnostics = try c.decodeIfPresent([WorkspaceDiagnostic].self, forKey: .diagnostics) ?? []
        self.warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
        self.errors = try c.decodeIfPresent([String].self, forKey: .errors) ?? []
        self.workspaceJSON = try c.decodeIfPresent(String.self, forKey: .workspaceJSON) ?? ""
    }
}

public struct WorkspaceShareExportResult: Codable, Sendable, Equatable {
    public let ok: Bool
    public let uri: String
    public let exportedCount: Int
    public let warnings: [String]
    public let errors: [String]

    enum CodingKeys: String, CodingKey {
        case ok, uri, warnings, errors
        case exportedCount = "exported_count"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.uri = try c.decodeIfPresent(String.self, forKey: .uri) ?? ""
        self.exportedCount = try c.decodeIfPresent(Int.self, forKey: .exportedCount) ?? 0
        self.warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
        self.errors = try c.decodeIfPresent([String].self, forKey: .errors) ?? []
    }
}

public struct WorkspaceShareImportResult: Codable, Sendable, Equatable {
    public let ok: Bool
    public let importedIds: [String]
    public let warnings: [String]
    public let errors: [String]
    public let workspaceJSON: String

    enum CodingKeys: String, CodingKey {
        case ok, warnings, errors
        case importedIds = "imported_ids"
        case workspaceJSON = "workspace_json"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.importedIds = try c.decodeIfPresent([String].self, forKey: .importedIds) ?? []
        self.warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
        self.errors = try c.decodeIfPresent([String].self, forKey: .errors) ?? []
        self.workspaceJSON = try c.decodeIfPresent(String.self, forKey: .workspaceJSON) ?? ""
    }
}

public struct WorkspaceSyncSealResult: Codable, Sendable, Equatable {
    public let ok: Bool
    public let revision: Int64
    public let updatedAtMs: Int64
    public let blobName: String
    public let envelopeSha256: String
    public let warnings: [String]
    public let errors: [String]
    public let envelopeJSON: String

    enum CodingKeys: String, CodingKey {
        case ok, revision, warnings, errors
        case updatedAtMs = "updated_at_ms"
        case blobName = "blob_name"
        case envelopeSha256 = "envelope_sha256"
        case envelopeJSON = "envelope_json"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.revision = try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 0
        self.updatedAtMs = try c.decodeIfPresent(Int64.self, forKey: .updatedAtMs) ?? 0
        self.blobName = try c.decodeIfPresent(String.self, forKey: .blobName) ?? WorkspaceDocument.syncBlobNameV2
        self.envelopeSha256 = try c.decodeIfPresent(String.self, forKey: .envelopeSha256) ?? ""
        self.warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
        self.errors = try c.decodeIfPresent([String].self, forKey: .errors) ?? []
        self.envelopeJSON = try c.decodeIfPresent(String.self, forKey: .envelopeJSON) ?? ""
    }
}

public struct WorkspaceSyncOpenResult: Codable, Sendable, Equatable {
    public let ok: Bool
    public let revision: Int64
    public let updatedAtMs: Int64
    public let deviceLabel: String
    public let warnings: [String]
    public let errors: [String]
    public let restoredSecretFiles: [String]
    public let workspaceJSON: String

    enum CodingKeys: String, CodingKey {
        case ok, revision, warnings, errors
        case updatedAtMs = "updated_at_ms"
        case deviceLabel = "device_label"
        case restoredSecretFiles = "restored_secret_files"
        case workspaceJSON = "workspace_json"
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        self.ok = try c.decodeIfPresent(Bool.self, forKey: .ok) ?? false
        self.revision = try c.decodeIfPresent(Int64.self, forKey: .revision) ?? 0
        self.updatedAtMs = try c.decodeIfPresent(Int64.self, forKey: .updatedAtMs) ?? 0
        self.deviceLabel = try c.decodeIfPresent(String.self, forKey: .deviceLabel) ?? ""
        self.warnings = try c.decodeIfPresent([String].self, forKey: .warnings) ?? []
        self.errors = try c.decodeIfPresent([String].self, forKey: .errors) ?? []
        self.restoredSecretFiles = try c.decodeIfPresent([String].self, forKey: .restoredSecretFiles) ?? []
        self.workspaceJSON = try c.decodeIfPresent(String.self, forKey: .workspaceJSON) ?? ""
    }
}

/// Cleartext metadata header of a `nexus-sync-v1` E2EE envelope (`nexus-workspace-v2.enc`).
public struct WorkspaceSyncEnvelope: Codable, Sendable, Equatable {
    public static let expectedFormat = "nexus-sync-v1"

    public let format: String
    public let kdf: String
    public let kdfN: Int
    public let kdfR: Int
    public let kdfP: Int
    public let aead: String
    public let saltB64: String
    public let nonceB64: String
    public let revision: Int64
    public let updatedAtMs: Int64
    public let deviceLabel: String
    public let plaintextSha256: String
    public let ciphertextB64: String

    enum CodingKeys: String, CodingKey {
        case format, kdf, aead, revision
        case kdfN = "kdf_n"
        case kdfR = "kdf_r"
        case kdfP = "kdf_p"
        case saltB64 = "salt_b64"
        case nonceB64 = "nonce_b64"
        case updatedAtMs = "updated_at_ms"
        case deviceLabel = "device_label"
        case plaintextSha256 = "plaintext_sha256"
        case ciphertextB64 = "ciphertext_b64"
    }

    public static func decode(from jsonText: String) throws -> WorkspaceSyncEnvelope {
        guard let data = jsonText.data(using: .utf8) else {
            throw WorkspaceBridgeError.invalidJSON("envelope is not valid UTF-8")
        }
        let env: WorkspaceSyncEnvelope
        do {
            env = try JSONDecoder().decode(WorkspaceSyncEnvelope.self, from: data)
        } catch {
            throw WorkspaceBridgeError.invalidJSON(error.localizedDescription)
        }
        guard env.format == Self.expectedFormat else {
            throw WorkspaceBridgeError.invalidEnvelopeFormat(env.format)
        }
        return env
    }
}
