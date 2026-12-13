import Foundation

/// Credential-bearing URL detection and plaintext persistence migration checks for `WorkspaceSecretVault`.
public extension WorkspaceSecretVault {
    /// Returns `true` when `raw` is a subscription URL that embeds credentials via userinfo
    /// (`user:pass@host`), query parameters (e.g. `?token=...`), or credential-like fragments.
    /// Already-vaulted `keychain://` references return `false`.
    static func isCredentialBearingURL(_ raw: String) -> Bool {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !hasAnyKeychainScheme(trimmed) else { return false }

        if let components = URLComponents(string: trimmed) {
            if components.user != nil || components.password != nil {
                return true
            }
            if let query = components.percentEncodedQuery, !query.isEmpty {
                return true
            }
            if let fragment = components.percentEncodedFragment, !fragment.isEmpty {
                if fragment.contains("=") || isSensitiveHeaderName(fragment) {
                    return true
                }
            }
        }

        // Fallback lexical scan for URLs with unusual characters that URLComponents cannot parse.
        if let schemeRange = trimmed.range(of: "://") {
            let afterScheme = trimmed[schemeRange.upperBound...]
            let authorityEnd = afterScheme.firstIndex(where: { $0 == "/" || $0 == "?" || $0 == "#" }) ?? afterScheme.endIndex
            let authority = afterScheme[..<authorityEnd]
            if authority.contains("@") {
                return true
            }
        }
        if let qIdx = trimmed.firstIndex(of: "?") {
            let afterQ = trimmed[trimmed.index(after: qIdx)...]
            let queryEnd = afterQ.firstIndex(of: "#") ?? afterQ.endIndex
            if !afterQ[..<queryEnd].isEmpty {
                return true
            }
        }
        return false
    }

    /// Returns `true` if a persisted SQLite workspace still contains plaintext secrets requiring vaulting.
    func needsPersistenceMigration(in doc: WorkspaceDocument) -> Bool {
        hasPlaintextSecrets(in: doc)
    }
}
