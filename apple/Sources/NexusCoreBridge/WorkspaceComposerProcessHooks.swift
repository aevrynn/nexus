import Foundation
#if canImport(Darwin)
import Darwin
#endif

#if os(macOS)
private final class LockedPipeDataBox: @unchecked Sendable {
    private let lock = NSLock()
    private var data = Data()

    func set(_ value: Data) {
        lock.lock()
        defer { lock.unlock() }
        data = value
    }

    func get() -> Data {
        lock.lock()
        defer { lock.unlock() }
        return data
    }
}
#endif

public extension EmbeddedCoreHooks {
    /// Production macOS CLI-backed `EmbeddedCoreHooks` invoking the bundled/configured `nexus`
    /// binary for `workspace compose` (`--json-result`) using ephemeral `0700`/`0600` private
    /// staging files unconditionally deleted in `defer`. Secret GC is intentionally deferred until
    /// confirmed config publication/reload via `WorkspaceComposerBridge.commitAppliedSecretGeneration`.
    /// On iOS/non-macOS platforms, use `EmbeddedCoreHooks.embeddedCAPI()` instead.
    static func cliBacked(coreBinaryPath: String?) -> EmbeddedCoreHooks {
        #if os(macOS)
        let binaryPath = (coreBinaryPath ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        return EmbeddedCoreHooks(
            version: {
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else { return "" }
                let out = runCoreProcess(executablePath: binaryPath, arguments: ["--version"])
                return out.code == 0 ? out.stdout.trimmingCharacters(in: .whitespacesAndNewlines) : ""
            },
            runArgs: { args, ready in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else { return -1 }
                return runCoreProcess(executablePath: binaryPath, arguments: args, onLaunch: ready).code
            },
            checkConfig: { configPath in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else { return -1 }
                return runCoreProcess(executablePath: binaryPath, arguments: ["check", "--config", configPath]).code
            },
            requestStop: {},
            requestReload: {},
            composeWorkspace: { wsJSON, hostJSON, secretsDir, activeProfileID in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let wsURL = tmpDir.appendingPathComponent("workspace.json")
                    let hostURL = tmpDir.appendingPathComponent("host.json")
                    try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(hostJSON.utf8), to: hostURL)
                    var args = [
                        "workspace", "compose",
                        "--workspace", wsURL.path,
                        "--host", hostURL.path,
                        "--secrets-dir", secretsDir,
                        "--json-result",
                    ]
                    if !activeProfileID.isEmpty {
                        args.append(contentsOf: ["--active", activeProfileID])
                    }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            },
            refreshSubscription: { wsJSON, subID, payload, format, nowMs in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let wsURL = tmpDir.appendingPathComponent("workspace.json")
                    let payloadURL = tmpDir.appendingPathComponent("payload.txt")
                    try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(payload.utf8), to: payloadURL)
                    var args = [
                        "workspace", "refresh-subscription",
                        "--workspace", wsURL.path,
                        "--subscription-id", subID,
                        "--payload", payloadURL.path,
                        "--format", format.isEmpty ? "auto" : format,
                        "--json-result",
                    ]
                    if nowMs > 0 { args.append(contentsOf: ["--now-ms", String(nowMs)]) }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            },
            composeRawKdlOverride: { rawKdl, hostJSON, secretsDir, wsJSON, untrusted, overrideDns in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let rawURL = tmpDir.appendingPathComponent("raw.kdl")
                    let hostURL = tmpDir.appendingPathComponent("host.json")
                    try WorkspaceStore.atomicWrite0600(data: Data(rawKdl.utf8), to: rawURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(hostJSON.utf8), to: hostURL)
                    var args = [
                        "workspace", "compose",
                        "--host-override",
                        "--raw-kdl", rawURL.path,
                        "--host", hostURL.path,
                        "--json-result",
                    ]
                    if !secretsDir.isEmpty {
                        args.append(contentsOf: ["--secrets-dir", secretsDir])
                    }
                    if !wsJSON.isEmpty {
                        let wsURL = tmpDir.appendingPathComponent("workspace.json")
                        try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                        args.append(contentsOf: ["--workspace", wsURL.path])
                    }
                    if untrusted { args.append("--untrusted") }
                    if overrideDns { args.append("--override-dns") }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            },
            exportShare: { wsJSON, entityIDs in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let wsURL = tmpDir.appendingPathComponent("workspace.json")
                    try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                    var args = ["workspace", "export-share", "--workspace", wsURL.path, "--json-result"]
                    for entityID in entityIDs where !entityID.isEmpty {
                        args.append(contentsOf: ["--id", entityID])
                    }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            },
            importShare: { wsJSON, uri, subID in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let wsURL = tmpDir.appendingPathComponent("workspace.json")
                    let uriURL = tmpDir.appendingPathComponent("share.uri")
                    try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(uri.utf8), to: uriURL)
                    var args = [
                        "workspace", "import-share",
                        "--workspace", wsURL.path,
                        "--uri-file", uriURL.path,
                        "--json-result",
                    ]
                    if !subID.isEmpty { args.append(contentsOf: ["--subscription-id", subID]) }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            },
            sealSync: { wsJSON, passphrase, deviceLabel, secretsDir in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let wsURL = tmpDir.appendingPathComponent("workspace.json")
                    let passURL = tmpDir.appendingPathComponent("passphrase.secret")
                    try WorkspaceStore.atomicWrite0600(data: Data(wsJSON.utf8), to: wsURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(passphrase.utf8), to: passURL)
                    var args = [
                        "workspace", "seal-sync",
                        "--workspace", wsURL.path,
                        "--passphrase-file", passURL.path,
                        "--json-result",
                    ]
                    if !deviceLabel.isEmpty { args.append(contentsOf: ["--device-label", deviceLabel]) }
                    if !secretsDir.isEmpty { args.append(contentsOf: ["--secrets-dir", secretsDir]) }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            },
            openSync: { envJSON, passphrase, secretsDir in
                guard !binaryPath.isEmpty, FileManager.default.isExecutableFile(atPath: binaryPath) else {
                    return (-1, "", "Core binary unavailable: \(binaryPath)")
                }
                return withPrivateTempDirectory { tmpDir in
                    let envURL = tmpDir.appendingPathComponent("envelope.enc")
                    let passURL = tmpDir.appendingPathComponent("passphrase.secret")
                    try WorkspaceStore.atomicWrite0600(data: Data(envJSON.utf8), to: envURL)
                    try WorkspaceStore.atomicWrite0600(data: Data(passphrase.utf8), to: passURL)
                    var args = [
                        "workspace", "open-sync",
                        "--envelope", envURL.path,
                        "--passphrase-file", passURL.path,
                        "--json-result",
                    ]
                    if !secretsDir.isEmpty { args.append(contentsOf: ["--secrets-dir", secretsDir]) }
                    let res = runCoreProcess(executablePath: binaryPath, arguments: args)
                    return (res.code, res.stdout, res.stderr)
                }
            }
        )
        #else
        _ = coreBinaryPath
        return EmbeddedCoreHooks(
            version: { "" },
            runArgs: { _, _ in -1 },
            checkConfig: { _ in -1 },
            requestStop: {},
            requestReload: {}
        )
        #endif
    }

    #if os(macOS)
    private static func withPrivateTempDirectory(
        _ body: (URL) throws -> (code: Int32, resultJSON: String, errorMessage: String)
    ) -> (code: Int32, resultJSON: String, errorMessage: String) {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("nexus-compose-\(UUID().uuidString)", isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: dir,
                withIntermediateDirectories: true,
                attributes: [.posixPermissions: 0o700]
            )
            #if canImport(Darwin)
            _ = Darwin.chmod(dir.path, mode_t(0o700))
            #endif
        } catch {
            return (-1, "", error.localizedDescription)
        }
        defer {
            wipeDirectoryFiles(dir)
            try? FileManager.default.removeItem(at: dir)
        }
        do {
            return try body(dir)
        } catch {
            return (-1, "", error.localizedDescription)
        }
    }

    private static func wipeDirectoryFiles(_ dir: URL) {
        guard let items = try? FileManager.default.contentsOfDirectory(
            at: dir, includingPropertiesForKeys: [.isRegularFileKey], options: [.skipsSubdirectoryDescendants]
        ) else { return }
        for url in items {
            if let values = try? url.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey]),
               values.isRegularFile == true,
               let size = values.fileSize, size > 0,
               let fh = try? FileHandle(forWritingTo: url) {
                let zeros = Data(count: min(size, 65536))
                var rem = size
                while rem > 0 {
                    let chunk = min(rem, zeros.count)
                    try? fh.write(contentsOf: chunk == zeros.count ? zeros : Data(count: chunk))
                    rem -= chunk
                }
                try? fh.synchronize()
                try? fh.close()
            }
        }
    }

    private static func readHandleBounded(_ handle: FileHandle, maxBytes: Int) -> Data {
        var out = Data()
        while true {
            let chunk = (try? handle.read(upToCount: 65536)) ?? Data()
            if chunk.isEmpty { break }
            let room = maxBytes - out.count
            if room > 0 { out.append(chunk.prefix(room)) }
        }
        return out
    }

    private static func runCoreProcess(
        executablePath: String,
        arguments: [String],
        timeoutSeconds: Double = 30.0,
        onLaunch: () -> Void = {}
    ) -> (code: Int32, stdout: String, stderr: String) {
        let process = Process()
        process.executableURL = URL(fileURLWithPath: executablePath)
        process.arguments = arguments
        let outPipe = Pipe()
        let errPipe = Pipe()
        process.standardOutput = outPipe
        process.standardError = errPipe
        do {
            try process.run()
            onLaunch()
        } catch {
            return (-1, "", error.localizedDescription)
        }
        let outBox = LockedPipeDataBox()
        let errBox = LockedPipeDataBox()
        let outHandle = outPipe.fileHandleForReading
        let errHandle = errPipe.fileHandleForReading
        let group = DispatchGroup()
        let queue = DispatchQueue.global(qos: .userInitiated)
        let maxPipeBytes = 16 * 1024 * 1024
        group.enter()
        queue.async {
            outBox.set(readHandleBounded(outHandle, maxBytes: maxPipeBytes))
            group.leave()
        }
        group.enter()
        queue.async {
            errBox.set(readHandleBounded(errHandle, maxBytes: 1024 * 1024))
            group.leave()
        }
        let deadline = DispatchTime.now() + timeoutSeconds
        if group.wait(timeout: deadline) == .timedOut {
            if process.isRunning { process.terminate() }
            _ = group.wait(timeout: .now() + 2.0)
            if process.isRunning { kill(process.processIdentifier, SIGKILL) }
            try? outHandle.close()
            try? errHandle.close()
            process.waitUntilExit()
            return (-1, "", "Core helper process timed out")
        }
        process.waitUntilExit()
        return (
            process.terminationStatus,
            String(decoding: outBox.get(), as: UTF8.self),
            String(decoding: errBox.get(), as: UTF8.self)
        )
    }
    #endif
}
