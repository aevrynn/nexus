import Foundation

public enum SubscriptionInfoParser {
    public static func parseHeaders(userinfo: String?, profileTitle: String?) -> WorkspaceSubscriptionUsage {
        let quad = parseUserinfo(userinfo ?? "")
        return WorkspaceSubscriptionUsage(
            uploadBytes: quad.upload,
            downloadBytes: quad.download,
            totalBytes: quad.total,
            expireUnixSec: quad.expire,
            profileTitle: decodeProfileTitle(profileTitle ?? "")
        )
    }

    public static func parseUserinfo(_ raw: String) -> (upload: Int64, download: Int64, total: Int64, expire: Int64) {
        var upload: Int64 = -1
        var download: Int64 = -1
        var total: Int64 = -1
        var expire: Int64 = -1
        for part in raw.split(separator: ";") {
            guard let eq = part.firstIndex(of: "="), eq > part.startIndex else { continue }
            let key = part[..<eq].trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
            let valueStr = part[part.index(after: eq)...].trimmingCharacters(in: .whitespacesAndNewlines)
            guard let parsed = parseNonNegativeInt64(valueStr) else { continue }
            switch key {
            case "upload": upload = parsed
            case "download": download = parsed
            case "total": total = parsed
            case "expire": expire = parsed
            default: break
            }
        }
        return (upload, download, total, expire)
    }

    public static func decodeProfileTitle(_ raw: String) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "" }
        let decoded: String
        if trimmed.lowercased().hasPrefix("base64:") {
            let b64 = String(trimmed.dropFirst(7)).trimmingCharacters(in: .whitespacesAndNewlines)
            let maybe = decodeBase64Relaxed(b64)
            decoded = maybe.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty ? trimmed : maybe
        } else if trimmed.contains("%") {
            decoded = trimmed.removingPercentEncoding ?? trimmed
        } else {
            decoded = trimmed
        }
        return String(sanitizeControlChars(decoded).prefix(128))
    }

    public static func sanitizeSafeURL(_ raw: String) -> String {
        let trimmed = sanitizeControlChars(raw.trimmingCharacters(in: .whitespacesAndNewlines))
        guard !trimmed.isEmpty, !trimmed.contains(where: { $0.isWhitespace }) else { return "" }
        guard let colon = trimmed.firstIndex(of: ":"), colon > trimmed.startIndex else { return "" }
        let scheme = String(trimmed[..<colon]).lowercased()
        guard scheme == "http" || scheme == "https" else { return "" }
        guard trimmed.lowercased().hasPrefix("\(scheme)://") else { return "" }
        return String(trimmed.prefix(512))
    }

    private static func parseNonNegativeInt64(_ raw: String) -> Int64? {
        guard !raw.isEmpty else { return nil }
        if let direct = Int64(raw) { return direct >= 0 ? direct : nil }
        guard let dbl = Double(raw), dbl.isFinite, dbl >= 0.0, dbl <= Double(Int64.max) else { return nil }
        return Int64(dbl)
    }

    private static func decodeBase64Relaxed(_ raw: String) -> String {
        let compact = raw.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard !compact.isEmpty else { return "" }
        let padCount = (4 - (compact.count % 4)) % 4
        let padded = compact + String(repeating: "=", count: padCount)
        guard let data = Data(base64Encoded: padded), let text = String(data: data, encoding: .utf8) else { return "" }
        return text
    }

    private static func sanitizeControlChars(_ text: String) -> String {
        var out = ""
        out.reserveCapacity(text.count)
        for scalar in text.unicodeScalars {
            if scalar.value >= 0x20 && scalar.value != 0x7F {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }
}

/// Workspace v2 subscription & secret-file maintenance helpers.
/// Production subscription refreshes run through Core's canonical 5-tier matcher
/// (`WorkspaceComposerBridge.refreshSubscription` -> `nexus_core_workspace_refresh_subscription`).
public enum WorkspaceSubscriptionHelpers {
    public static func filterOutboundsByRegex(
        _ outbounds: [WorkspaceOutbound],
        includeRegex: String,
        excludeRegex: String
    ) -> [WorkspaceOutbound] {
        let incPattern = includeRegex.trimmingCharacters(in: .whitespacesAndNewlines)
        let excPattern = excludeRegex.trimmingCharacters(in: .whitespacesAndNewlines)
        let inc = incPattern.isEmpty ? nil : (try? NSRegularExpression(pattern: incPattern))
        let exc = excPattern.isEmpty ? nil : (try? NSRegularExpression(pattern: excPattern))
        guard inc != nil || exc != nil else { return outbounds }

        return outbounds.filter { item in
            let label = item.displayName
            let range = NSRange(label.startIndex..<label.endIndex, in: label)
            let includeOK = inc.map { $0.firstMatch(in: label, range: range) != nil } ?? true
            let excludeHit = exc.map { $0.firstMatch(in: label, range: range) != nil } ?? false
            return includeOK && !excludeHit
        }
    }

    /// Detects broken leaf detours, subscription default detours, group static members, and scheme targets.
    public static func findBrokenReferences(in workspace: WorkspaceDocument) -> [String] {
        let outboundIds = Set(workspace.outbounds.map(\.id))
        let groupIds = Set(workspace.groups.map(\.id))
        let groupTags = Set(workspace.groups.map(\.tag))
        let outboundTags = Set(workspace.outbounds.map(\.tag))
        let validTargets = outboundIds.union(groupIds).union(groupTags).union(outboundTags).union(["direct", "block"])

        var broken: [String] = []
        for ob in workspace.outbounds where !ob.detourTarget.isEmpty {
            if !outboundIds.contains(ob.detourTarget) || ob.detourTarget == ob.id {
                broken.append("outbound:\(ob.id):detour->\(ob.detourTarget)")
            }
        }
        for sub in workspace.subscriptions where !sub.defaultDetourTarget.isEmpty {
            if !outboundIds.contains(sub.defaultDetourTarget) {
                broken.append("sub:\(sub.id):detour->\(sub.defaultDetourTarget)")
            }
        }
        for grp in workspace.groups {
            for member in grp.staticMembers where !member.isEmpty && !validTargets.contains(member) {
                broken.append("group:\(grp.id):member->\(member)")
            }
        }
        for scheme in workspace.routingSchemes {
            if !scheme.defaultTarget.isEmpty && !validTargets.contains(scheme.defaultTarget) {
                broken.append("scheme:\(scheme.id):default->\(scheme.defaultTarget)")
            }
            for rule in scheme.rules where !rule.target.isEmpty && !validTargets.contains(rule.target) {
                broken.append("scheme:\(scheme.id):rule:\(rule.id)->\(rule.target)")
            }
        }
        return broken
    }

    /// Fail-closed orphan secret file GC covering `.secret`, `.pem`, and `.ech`.
    /// Preserves both `activeSecretFiles` and `previousGenerationSecretFiles` for safe Core hot-reloads,
    /// and never deletes anything when `composeOk == false`.
    @discardableResult
    public static func gcOrphanSecretFiles(
        in secretsDir: URL,
        activeSecretFiles: [String],
        previousGenerationSecretFiles: [String] = [],
        composeOk: Bool,
        fileManager: FileManager = .default
    ) -> [URL] {
        guard composeOk else { return [] }
        var isDir: ObjCBool = false
        guard fileManager.fileExists(atPath: secretsDir.path, isDirectory: &isDir), isDir.boolValue else {
            return []
        }

        let protected = Set((activeSecretFiles + previousGenerationSecretFiles).map {
            URL(fileURLWithPath: $0).resolvingSymlinksInPath().standardizedFileURL.path
        })
        let managedExts: Set<String> = ["secret", "pem", "ech"]
        guard let entries = try? fileManager.contentsOfDirectory(
            at: secretsDir,
            includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
            options: [.skipsSubdirectoryDescendants]
        ) else {
            return []
        }

        var deleted: [URL] = []
        for url in entries {
            let ext = url.pathExtension.lowercased()
            guard managedExts.contains(ext) else { continue }
            guard let vals = try? url.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
                  vals.isRegularFile == true,
                  vals.isSymbolicLink != true
            else { continue }
            let canonical = url.resolvingSymlinksInPath().standardizedFileURL.path
            if !protected.contains(canonical) {
                if (try? fileManager.removeItem(at: url)) != nil {
                    deleted.append(url)
                }
            }
        }
        return deleted
    }
}
