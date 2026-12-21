#if os(macOS) || os(iOS)
import Foundation
import NexusCoreBridge

/// Live subscription HTTP refresh (with Core 5-tier matcher + fallback share-link parser),
/// reload operation polling (`/v1/operations/{id}`), core restart, and selector-safe probing.
extension NexusAppModel {
    private static let maxSubscriptionPayloadBytes = 8 * 1024 * 1024

    func setAppLanguage(_ language: NexusAppLanguage) {
        guard !isStorageBlocked else {
            actionErrorMessage = ClientStorageGuard.formatBlockedWriteMessage(storageErrorMessage ?? "")
            return
        }
        guard language != appLanguage else { return }
        languageSaveGeneration &+= 1
        appLanguage = language
        let db = clientDatabase
        let previous = languageSaveTask
        languageSaveTask = Task {
            _ = await previous?.value
            try? await LanguagePreferenceStore.save(language, to: db)
        }
    }

    func fetchAndRefreshSubscription(_ id: String) async {
        guard ensureStorageWritable() else { return }
        guard !refreshingSubscriptionIds.contains(id) else { return }
        guard let existingSub = workspace.subscriptions.first(where: { $0.id == id }) else { return }

        refreshingSubscriptionIds.insert(id)
        defer { refreshingSubscriptionIds.remove(id) }

        let resolvedSub: WorkspaceSubscriptionItem
        do {
            let probeDoc = WorkspaceDocument(subscriptions: [existingSub])
            let resolvedDoc = try workspaceSecretVault.resolveSecrets(in: probeDoc)
            resolvedSub = resolvedDoc.subscriptions.first ?? existingSub
        } catch {
            actionErrorMessage = "读取订阅凭据失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return
        }

        let rawURL = resolvedSub.url.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: rawURL),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https"
        else {
            actionErrorMessage = "订阅链接无效"
            return
        }

        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = 15
        cfg.timeoutIntervalForResource = 25
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        let customHeaderNames = Set(resolvedSub.requestHeaders.keys.map { $0.trimmingCharacters(in: .whitespacesAndNewlines).lowercased() })
        let redirectDelegate = SubscriptionRedirectDelegate(initialURL: url, customHeaderNames: customHeaderNames)
        let urlSession = URLSession(configuration: cfg)
        defer { urlSession.finishTasksAndInvalidate() }

        var request = URLRequest(url: url)
        request.httpMethod = "GET"
        let ua = resolvedSub.userAgent.trimmingCharacters(in: .whitespacesAndNewlines)
        request.setValue(ua.isEmpty ? "Nexus/\(Self.appVersionLabel)" : ua, forHTTPHeaderField: "User-Agent")
        for (headerKey, headerVal) in resolvedSub.requestHeaders {
            let trimmedKey = headerKey.trimmingCharacters(in: .whitespacesAndNewlines)
            if !trimmedKey.isEmpty {
                request.setValue(headerVal, forHTTPHeaderField: trimmedKey)
            }
        }

        let data: Data
        let httpResponse: HTTPURLResponse
        do {
            let (byteStream, resp) = try await urlSession.bytes(for: request, delegate: redirectDelegate)
            guard let http = resp as? HTTPURLResponse else {
                actionErrorMessage = "订阅响应无效"
                return
            }
            guard (200..<300).contains(http.statusCode) else {
                actionErrorMessage = "订阅更新失败（HTTP \(http.statusCode)）"
                return
            }
            if http.expectedContentLength > Int64(Self.maxSubscriptionPayloadBytes) {
                actionErrorMessage = "订阅内容超过大小上限"
                return
            }
            var buffer = Data()
            buffer.reserveCapacity(min(Self.maxSubscriptionPayloadBytes, 64 * 1024))
            for try await byte in byteStream {
                buffer.append(byte)
                if buffer.count > Self.maxSubscriptionPayloadBytes {
                    actionErrorMessage = "订阅内容超过大小上限"
                    return
                }
            }
            data = buffer
            httpResponse = http
        } catch {
            actionErrorMessage = "拉取订阅失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return
        }

        var headerMap: [String: String] = [:]
        for (key, value) in httpResponse.allHeaderFields {
            headerMap[String(describing: key)] = String(describing: value)
        }
        let parsedHeaders = SubscriptionInfoParser.parseHeaders(headerMap)
        let bodyText = String(decoding: data, as: UTF8.self)
        let nowMs = Int64(Date().timeIntervalSince1970 * 1000)

        var updatedDoc: WorkspaceDocument
        do {
            let refreshRes = try await composerBridge.refreshSubscription(
                workspace: workspace,
                subscriptionID: id,
                payload: bodyText,
                format: "auto",
                nowMs: nowMs
            )
            updatedDoc = try WorkspaceDocument.decodeCanonicalJSON(refreshRes.workspaceJSON)
        } catch WorkspaceBridgeError.hookUnavailable {
            guard existingSub.kind == .nodeList else {
                actionErrorMessage = "完整配置订阅更新需要可用的 Core 解析能力"
                return
            }
            updatedDoc = fallbackRefreshSubscriptionNodes(
                workspace: workspace,
                subscription: existingSub,
                payload: bodyText,
                nowMs: nowMs
            )
        } catch {
            actionErrorMessage = "解析订阅失败：\(NexusDisplayCopy.friendlyErrorMessage(error))"
            return
        }

        if let subIdx = updatedDoc.subscriptions.firstIndex(where: { $0.id == id }) {
            var mergedUsage = updatedDoc.subscriptions[subIdx].usage
            let incoming = parsedHeaders.usage
            if incoming.uploadBytes >= 0 { mergedUsage.uploadBytes = incoming.uploadBytes }
            if incoming.downloadBytes >= 0 { mergedUsage.downloadBytes = incoming.downloadBytes }
            if incoming.totalBytes >= 0 { mergedUsage.totalBytes = incoming.totalBytes }
            if incoming.expireUnixSec >= 0 { mergedUsage.expireUnixSec = incoming.expireUnixSec }
            if !incoming.profileTitle.isEmpty { mergedUsage.profileTitle = incoming.profileTitle }
            if !incoming.webPageUrl.isEmpty { mergedUsage.webPageUrl = incoming.webPageUrl }
            if !incoming.supportUrl.isEmpty { mergedUsage.supportUrl = incoming.supportUrl }
            updatedDoc.subscriptions[subIdx].usage = mergedUsage
            if parsedHeaders.updateIntervalMinutes > 0 {
                updatedDoc.subscriptions[subIdx].autoUpdateMinutes = parsedHeaders.updateIntervalMinutes
            }
            updatedDoc.subscriptions[subIdx].updatedAtMs = nowMs
        }

        let status = "订阅已更新"
        if await saveWorkspaceDocument(updatedDoc, successStatus: status) {
            await applyWorkspaceAfterMutation(successStatus: status)
        }
    }

    private func fallbackRefreshSubscriptionNodes(
        workspace base: WorkspaceDocument,
        subscription: WorkspaceSubscriptionItem,
        payload: String,
        nowMs: Int64
    ) -> WorkspaceDocument {
        var next = base
        guard subscription.kind == .nodeList else {
            if let idx = next.subscriptions.firstIndex(where: { $0.id == subscription.id }) {
                next.subscriptions[idx].updatedAtMs = nowMs
            }
            return next
        }
        let decodedText = Self.decodeBase64PayloadIfApplicable(payload) ?? payload
        var existingIDs = Set(next.outbounds.filter { $0.subscriptionId != subscription.id }.map(\.id))
        var parsedItems: [WorkspaceOutbound] = []
        for rawLine in decodedText.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespacesAndNewlines)
            guard !line.isEmpty, line.contains("://") else { continue }
            guard let parsed = try? ShareLinkParser.parse(line) else { continue }
            let newID = WorkspaceStore.newOutboundID(existing: existingIDs)
            existingIDs.insert(newID)
            var item = parsed.toWorkspaceOutbound(id: newID, sortOrder: parsedItems.count)
            item.subscriptionId = subscription.id
            parsedItems.append(item)
        }
        let filtered = WorkspaceSubscriptionHelpers.filterOutboundsByRegex(
            parsedItems,
            includeRegex: subscription.includeRegex,
            excludeRegex: subscription.excludeRegex
        )
        if !filtered.isEmpty {
            next.outbounds.removeAll { $0.subscriptionId == subscription.id }
            next.outbounds.append(contentsOf: filtered)
        }
        if let idx = next.subscriptions.firstIndex(where: { $0.id == subscription.id }) {
            next.subscriptions[idx].updatedAtMs = nowMs
        }
        return next
    }

    private static func decodeBase64PayloadIfApplicable(_ raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty, !trimmed.contains("://") else { return nil }
        let compact = trimmed.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let padCount = (4 - (compact.count % 4)) % 4
        let padded = compact + String(repeating: "=", count: padCount)
        guard let decoded = Data(base64Encoded: padded),
              let text = String(data: decoded, encoding: .utf8),
              text.contains("://")
        else { return nil }
        return text
    }

    func updateSubscription(_ updated: WorkspaceSubscriptionItem) async {
        guard ensureStorageWritable() else { return }
        guard let idx = workspace.subscriptions.firstIndex(where: { $0.id == updated.id }) else { return }
        let cleanedURL: String
        if WorkspaceSecretVault.hasAnyKeychainScheme(updated.url) {
            cleanedURL = updated.url.trimmingCharacters(in: .whitespacesAndNewlines)
        } else {
            cleanedURL = SubscriptionInfoParser.sanitizeSafeURL(updated.url)
        }
        guard !cleanedURL.isEmpty else {
            actionErrorMessage = "订阅链接无效"
            return
        }
        var next = workspace
        var item = next.subscriptions[idx]
        item.name = updated.name.trimmingCharacters(in: .whitespacesAndNewlines)
        item.url = cleanedURL
        item.kind = updated.kind
        next.subscriptions[idx] = item
        let status = "订阅已保存"
        if await saveWorkspaceDocument(next, successStatus: status) {
            await applyWorkspaceAfterMutation(successStatus: status)
        }
    }

    func pollReloadUntilTerminal(_ initial: ReloadOperationResult) async -> ReloadOperationResult {
        (try? await httpControl.followOperation(initial, attempts: 15)) ?? initial
    }

    func restartService() async {
        await setServiceRunning(false)
        await setServiceRunning(true)
    }

    func cancelProbe() {
        probeTask?.cancel()
        probeTask = nil
        probingOutbounds.removeAll()
        isProbingActiveExit = false
        lastProbeBanner = nil
    }

    func startProbe(group: String? = nil, targets: [String]? = nil, outbound: String? = nil) {
        guard isRunning, probeTask == nil else { return }
        lastProbeBanner = "测速中…"
        probeTask = Task { [weak self] in
            guard let self, !Task.isCancelled else { return }
            defer {
                if !Task.isCancelled {
                    self.probeTask = nil
                    if self.lastProbeBanner == "测速中…" { self.lastProbeBanner = nil }
                }
            }
            if let group {
                await self.probeGroup(group: group, targets: targets)
            } else if let outbound {
                await self.probeOutbound(tag: outbound)
            } else {
                await self.probeActiveExit()
            }
        }
    }

    private func probeActiveExit() async {
        guard isRunning, !isChangingConnection, !isProbingActiveExit,
              outboundMode.lowercased() != "direct", let group = primaryGroup else { return }
        isProbingActiveExit = true
        defer { if !Task.isCancelled { isProbingActiveExit = false } }
        if !group.active.isEmpty {
            await probeOutbound(tag: group.active)
        } else {
            await probeGroup(group: group.tag)
        }
    }

    private func probeGroup(group: String, targets: [String]? = nil) async {
        guard isRunning, let target = effectiveGroups.first(where: { $0.tag == group }) else { return }
        let client = httpControl
        let title = NexusDisplayCopy.groupDisplayTitle(target)
        if let defaults = target.probeTargets(visible: target.members) {
            let allowed = Set(target.members.map(\.name))
            let names = (targets ?? defaults).filter { allowed.contains($0) }
            guard !names.isEmpty else { return }
            var succeeded = 0
            for (index, name) in names.enumerated() {
                guard !Task.isCancelled, client === httpControl, isRunning else { return }
                guard probingOutbounds.insert(name).inserted else { continue }
                defer { if !Task.isCancelled { probingOutbounds.remove(name) } }
                lastProbeBanner = "测速中 · \(title)（\(index + 1)/\(names.count)）"
                if (try? await client.probeOutbound(tag: name)) != nil { succeeded += 1 }
            }
            guard !Task.isCancelled, client === httpControl, isRunning else { return }
            actionErrorMessage = nil
            lastProbeBanner = succeeded > 0 ? "已测速 · \(title)（\(succeeded)/\(names.count)）" : "测速失败 · \(title)"
            return
        }

        guard targets == nil else { return }
        let succeeded = (try? await client.probeGroup(tag: group)) != nil
        guard !Task.isCancelled, client === httpControl, isRunning else { return }
        if succeeded { actionErrorMessage = nil }
        lastProbeBanner = succeeded ? "已测速 · \(title)" : "测速失败 · \(title)"
        if succeeded { await refreshGroupSnapshot() }
    }
}

private final class SubscriptionRedirectDelegate: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private let initialScheme: String
    private let initialHost: String
    private let initialPort: Int?
    private let initialIsLoopback: Bool
    private let customHeaderNames: Set<String>

    init(initialURL: URL, customHeaderNames: Set<String>) {
        self.initialScheme = (initialURL.scheme ?? "").lowercased()
        self.initialHost = (initialURL.host ?? "").lowercased()
        self.initialPort = initialURL.port
        self.initialIsLoopback = AppleHostInboundValidation.isLoopbackHost(initialURL.host ?? "")
        self.customHeaderNames = customHeaderNames
    }

    func urlSession(
        _ session: URLSession,
        task: URLSessionTask,
        willPerformHTTPRedirection response: HTTPURLResponse,
        newRequest request: URLRequest,
        completionHandler: @escaping @Sendable (URLRequest?) -> Void
    ) {
        guard let nextURL = request.url,
              let nextScheme = nextURL.scheme?.lowercased(),
              nextScheme == "https" || nextScheme == "http"
        else {
            completionHandler(nil)
            return
        }
        // Reject HTTPS -> HTTP scheme downgrades and external -> loopback redirects.
        if initialScheme == "https" && nextScheme != "https" {
            completionHandler(nil)
            return
        }
        let nextHost = (nextURL.host ?? "").lowercased()
        if !initialIsLoopback && AppleHostInboundValidation.isLoopbackHost(nextHost) {
            completionHandler(nil)
            return
        }
        let sameOrigin = nextScheme == initialScheme && nextHost == initialHost && nextURL.port == initialPort
        if sameOrigin {
            completionHandler(request)
            return
        }
        var sanitized = request
        if let headers = sanitized.allHTTPHeaderFields {
            for key in headers.keys {
                let lower = key.lowercased()
                if lower == "authorization" || lower == "proxy-authorization" || lower == "cookie"
                    || customHeaderNames.contains(lower)
                    || WorkspaceSecretVault.isSensitiveHeaderName(lower) {
                    sanitized.setValue(nil, forHTTPHeaderField: key)
                }
            }
        }
        completionHandler(sanitized)
    }
}
#endif
