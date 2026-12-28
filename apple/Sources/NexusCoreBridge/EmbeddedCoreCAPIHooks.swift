import Foundation
#if canImport(NexusCoreC)
import NexusCoreC
#endif
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Resolves an exported C-ABI symbol from `include/nexus/core_c_api.h` linked into the current process.
public typealias EmbeddedCAPISymbolResolver = @Sendable (_ symbolName: String) -> UnsafeMutableRawPointer?

private final class RegisteredEmbeddedHooksBox: @unchecked Sendable {
    static let shared = RegisteredEmbeddedHooksBox()
    private let lock = NSLock()
    private var hooks: EmbeddedCoreHooks?

    func set(_ value: EmbeddedCoreHooks?) {
        lock.lock()
        defer { lock.unlock() }
        hooks = value
    }

    func get() -> EmbeddedCoreHooks? {
        lock.lock()
        defer { lock.unlock() }
        return hooks
    }
}

private final class TunBridgeCallbackBox: @unchecked Sendable {
    static let shared = TunBridgeCallbackBox()
    private let lock = NSLock()
    private var handler: (@Sendable (Data) -> Void)?

    func set(_ value: (@Sendable (Data) -> Void)?) {
        lock.lock()
        handler = value
        lock.unlock()
    }

    func dispatch(_ packet: Data) {
        lock.lock()
        let fn = handler
        lock.unlock()
        fn?(packet)
    }
}

private let tunBridgeOutboundTrampoline: @convention(c) (
    UnsafePointer<UInt8>?, Int, UnsafeMutableRawPointer?
) -> Void = { ptr, len, _ in
    guard let ptr, len > 0 else { return }
    TunBridgeCallbackBox.shared.dispatch(Data(bytes: ptr, count: len))
}

#if canImport(NexusCoreC)
private func cFuncPtr<T>(_ fn: T) -> UnsafeMutableRawPointer {
    unsafeBitCast(fn, to: UnsafeMutableRawPointer.self)
}
#endif

#if os(macOS)
// The handle is immutable and never closed. dlsym is thread-safe and the bound
// functions outlive all actors. Drop the annotation when Darwin has a Sendable handle.
private final class WorkspaceLibrary: @unchecked Sendable {
    static let bundled = WorkspaceLibrary()
    private let handle: UnsafeMutableRawPointer

    private init?() {
        guard let frameworks = Bundle.main.privateFrameworksURL else { return nil }
        let url = frameworks.appendingPathComponent("libnexus_workspace.dylib")
        let image: UnsafeMutableRawPointer? = url.withUnsafeFileSystemRepresentation { path in
            guard let path else { return nil }
            return Darwin.dlopen(path, RTLD_NOW | RTLD_LOCAL | RTLD_FIRST)
        }
        guard let image else { return nil }
        handle = image
    }

    func symbol(_ name: String) -> UnsafeMutableRawPointer? {
        name.withCString { Darwin.dlsym(handle, $0) }
    }
}
#endif

public extension EmbeddedCoreHooks {
    /// Registers an explicit embedded hook implementation (e.g. direct Swift/ObjC bridging in an iOS
    /// host app or Network Extension). Pass `nil` to clear and revert to `dlsym` C-ABI discovery.
    static func registerEmbeddedHooks(_ hooks: EmbeddedCoreHooks?) {
        RegisteredEmbeddedHooksBox.shared.set(hooks)
    }

    #if canImport(NexusCoreC)
    private static func staticLinkedCAPISymbol(_ symbolName: String) -> UnsafeMutableRawPointer? {
        switch symbolName {
        case "nexus_core_version":
            let fn: @convention(c) () -> UnsafePointer<CChar>? = nexus_core_version
            return cFuncPtr(fn)
        case "nexus_core_run_args_with_ready":
            let fn: NativeRunArgs = nexus_core_run_args_with_ready
            return cFuncPtr(fn)
        case "nexus_core_check_config":
            let fn: @convention(c) (UnsafePointer<CChar>?) -> Int32 = nexus_core_check_config
            return cFuncPtr(fn)
        case "nexus_core_request_stop":
            let fn: @convention(c) () -> Void = nexus_core_request_stop
            return cFuncPtr(fn)
        case "nexus_core_request_reload":
            let fn: @convention(c) () -> Void = nexus_core_request_reload
            return cFuncPtr(fn)
        case "nexus_core_request_network_change":
            let fn: @convention(c) () -> Void = nexus_core_request_network_change
            return cFuncPtr(fn)
        case "nexus_core_set_protect_fd_callback":
            let fn: @convention(c) (nexus_protect_fd_fn?, UnsafeMutableRawPointer?) -> Void = nexus_core_set_protect_fd_callback
            return cFuncPtr(fn)
        case "nexus_core_set_tun_fd":
            let fn: @convention(c) (Int32, Int32, Int32) -> Void = nexus_core_set_tun_fd
            return cFuncPtr(fn)
        case "nexus_core_tun_bridge_enable":
            let fn: @convention(c) (Int32, UInt16, nexus_packet_output_fn?, UnsafeMutableRawPointer?) -> Int32 = nexus_core_tun_bridge_enable
            return cFuncPtr(fn)
        case "nexus_core_tun_bridge_inject":
            let fn: @convention(c) (UnsafePointer<UInt8>?, Int) -> Int32 = nexus_core_tun_bridge_inject
            return cFuncPtr(fn)
        case "nexus_core_tun_bridge_pop_outbound":
            let fn: @convention(c) (UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>?) -> Int32 = nexus_core_tun_bridge_pop_outbound
            return cFuncPtr(fn)
        case "nexus_core_build_features":
            let fn: @convention(c) () -> UnsafePointer<CChar>? = nexus_core_build_features
            return cFuncPtr(fn)
        case "nexus_core_check_config_text":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_check_config_text
            return cFuncPtr(fn)
        case "nexus_core_convert_config":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_convert_config
            return cFuncPtr(fn)
        case "nexus_core_set_system_proxy":
            let fn: @convention(c) (Int32, UnsafePointer<CChar>?, UInt16, UInt16, UnsafePointer<CChar>?) -> Int32 = nexus_core_set_system_proxy
            return cFuncPtr(fn)
        case "nexus_core_runtime_info_json":
            let fn: @convention(c) (UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?) -> Int32 = nexus_core_runtime_info_json
            return cFuncPtr(fn)
        case "nexus_core_compose_workspace":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_compose_workspace
            return cFuncPtr(fn)
        case "nexus_core_workspace_refresh_subscription":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int64, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_workspace_refresh_subscription
            return cFuncPtr(fn)
        case "nexus_core_compose_raw_kdl_override":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int32, Int32, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_compose_raw_kdl_override
            return cFuncPtr(fn)
        case "nexus_core_workspace_export_share":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_workspace_export_share
            return cFuncPtr(fn)
        case "nexus_core_workspace_import_share":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_workspace_import_share
            return cFuncPtr(fn)
        case "nexus_core_workspace_seal_sync_v2":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_workspace_seal_sync_v2
            return cFuncPtr(fn)
        case "nexus_core_workspace_open_sync_v2":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = nexus_core_workspace_open_sync_v2
            return cFuncPtr(fn)
        default:
            return nil
        }
    }
    #endif

    /// Resolve each workspace operation from the bundled library when present.
    /// Runtime symbols continue to use the linked framework or process exports.
    static func defaultCAPISymbolResolver(_ symbolName: String) -> UnsafeMutableRawPointer? {
        #if os(macOS)
        if symbolName.hasPrefix("nexus_core_workspace_") || symbolName.hasPrefix("nexus_core_compose_") ||
            symbolName == "nexus_core_check_config_text" || symbolName == "nexus_core_convert_config",
           let library = WorkspaceLibrary.bundled {
            return library.symbol(symbolName)
        }
        #endif
        #if canImport(NexusCoreC)
        if let direct = staticLinkedCAPISymbol(symbolName) {
            return direct
        }
        #endif
        #if canImport(Darwin)
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        return symbolName.withCString { Darwin.dlsym(rtldDefault, $0) }
        #elseif canImport(Glibc)
        return symbolName.withCString { Glibc.dlsym(nil, $0) }
        #else
        _ = symbolName
        return nil
        #endif
    }

    /// Bind optional workspace hooks only for operations exported by this image.
    static func embeddedCAPI(
        useRegisteredOverride: Bool = true,
        includeWorkspace: Bool = true,
        symbolResolver: @escaping EmbeddedCAPISymbolResolver = EmbeddedCoreHooks.defaultCAPISymbolResolver
    ) -> EmbeddedCoreHooks {
        if useRegisteredOverride, let registered = RegisteredEmbeddedHooksBox.shared.get() {
            return registered
        }

        typealias VersionFn = @convention(c) () -> UnsafePointer<CChar>?
        typealias CheckConfigFn = @convention(c) (UnsafePointer<CChar>?) -> Int32
        typealias VoidFn = @convention(c) () -> Void
        typealias PacketOutputFn = @convention(c) (UnsafePointer<UInt8>?, Int, UnsafeMutableRawPointer?) -> Void
        typealias TunBridgeEnableFn = @convention(c) (Int32, UInt16, PacketOutputFn?, UnsafeMutableRawPointer?) -> Int32
        typealias TunBridgeInjectFn = @convention(c) (UnsafePointer<UInt8>?, Int) -> Int32
        typealias RuntimeInfoFn = @convention(c) (UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?) -> Int32
        func workspaceSymbol(_ name: String) -> UnsafeMutableRawPointer? {
            includeWorkspace ? symbolResolver(name) : nil
        }
        typealias RefreshSubFn = @Sendable @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int64,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias ComposeRawFn = @Sendable @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int32, Int32,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias TwoStrSizedFn = @Sendable @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias ThreeStrSizedFn = @Sendable @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias FourStrSizedFn = @Sendable @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32

        return EmbeddedCoreHooks(
            version: {
                guard let sym = symbolResolver("nexus_core_version") else { return "" }
                let fn = unsafeBitCast(sym, to: VersionFn.self)
                guard let ptr = fn() else { return "" }
                return String(cString: ptr)
            },
            runArgs: { args, ready in
                guard let symbol = symbolResolver("nexus_core_run_args_with_ready") else { return -1 }
                return runNativeCore(symbol, args: args, ready: ready)
            },
            checkConfig: { configPath in
                guard let sym = symbolResolver("nexus_core_check_config") else { return -1 }
                let fn = unsafeBitCast(sym, to: CheckConfigFn.self)
                return configPath.withCString { fn($0) }
            },
            requestStop: {
                guard let sym = symbolResolver("nexus_core_request_stop") else { return }
                unsafeBitCast(sym, to: VoidFn.self)()
            },
            requestReload: {
                guard let sym = symbolResolver("nexus_core_request_reload") else { return }
                unsafeBitCast(sym, to: VoidFn.self)()
            },
            requestNetworkChange: {
                guard let sym = symbolResolver("nexus_core_request_network_change") else { return }
                unsafeBitCast(sym, to: VoidFn.self)()
            },
            composeWorkspace: workspaceSymbol("nexus_core_compose_workspace").map { sym -> ComposeWorkspaceHook in
                let fn = unsafeBitCast(sym, to: FourStrSizedFn.self)
                return { wsJSON, hostJSON, secretsDir, activeProfileID in
                    wsJSON.withCString { wsPtr in
                        hostJSON.withCString { hostPtr in
                            secretsDir.withCString { secPtr in
                                activeProfileID.withCString { activePtr in
                                    Self.callSizedCAPI(symbolName: "nexus_core_compose_workspace") { outB, outC, outL, errB, errC in
                                        fn(wsPtr, hostPtr, secPtr, activePtr, outB, outC, outL, errB, errC)
                                    }
                                }
                            }
                        }
                    }
                }
            },
            refreshSubscription: workspaceSymbol("nexus_core_workspace_refresh_subscription").map { sym -> RefreshSubscriptionHook in
                let fn = unsafeBitCast(sym, to: RefreshSubFn.self)
                return { wsJSON, subID, payload, format, nowMs in
                    wsJSON.withCString { wsPtr in
                        subID.withCString { subPtr in
                            payload.withCString { payPtr in
                                format.withCString { fmtPtr in
                                    Self.callSizedCAPI(symbolName: "nexus_core_workspace_refresh_subscription") { outB, outC, outL, errB, errC in
                                        fn(wsPtr, subPtr, payPtr, fmtPtr, nowMs, outB, outC, outL, errB, errC)
                                    }
                                }
                            }
                        }
                    }
                }
            },
            composeRawKdlOverride: workspaceSymbol("nexus_core_compose_raw_kdl_override").map { sym -> ComposeRawKdlOverrideHook in
                let fn = unsafeBitCast(sym, to: ComposeRawFn.self)
                return { rawKdl, hostJSON, secretsDir, wsJSON, untrusted, overrideDns in
                    rawKdl.withCString { rawPtr in
                        hostJSON.withCString { hostPtr in
                            secretsDir.withCString { secPtr in
                                wsJSON.withCString { wsPtr in
                                    Self.callSizedCAPI(symbolName: "nexus_core_compose_raw_kdl_override") { outB, outC, outL, errB, errC in
                                        fn(
                                            rawPtr, hostPtr, secPtr, wsPtr,
                                            untrusted ? 1 : 0, overrideDns ? 1 : 0,
                                            outB, outC, outL, errB, errC
                                        )
                                    }
                                }
                            }
                        }
                    }
                }
            },
            exportShare: workspaceSymbol("nexus_core_workspace_export_share").map { sym -> ExportShareHook in
                let fn = unsafeBitCast(sym, to: TwoStrSizedFn.self)
                return { wsJSON, entityIDs in
                    let csv = entityIDs.joined(separator: ",")
                    return wsJSON.withCString { wsPtr in
                        csv.withCString { csvPtr in
                            Self.callSizedCAPI(symbolName: "nexus_core_workspace_export_share") { outB, outC, outL, errB, errC in
                                fn(wsPtr, csvPtr, outB, outC, outL, errB, errC)
                            }
                        }
                    }
                }
            },
            importShare: workspaceSymbol("nexus_core_workspace_import_share").map { sym -> ImportShareHook in
                let fn = unsafeBitCast(sym, to: ThreeStrSizedFn.self)
                return { wsJSON, uri, subID in
                    wsJSON.withCString { wsPtr in
                        uri.withCString { uriPtr in
                            subID.withCString { subPtr in
                                Self.callSizedCAPI(symbolName: "nexus_core_workspace_import_share") { outB, outC, outL, errB, errC in
                                    fn(wsPtr, uriPtr, subPtr, outB, outC, outL, errB, errC)
                                }
                            }
                        }
                    }
                }
            },
            sealSync: workspaceSymbol("nexus_core_workspace_seal_sync_v2").map { sym -> SealSyncHook in
                let fn = unsafeBitCast(sym, to: FourStrSizedFn.self)
                return { wsJSON, passphrase, deviceLabel, secretsDir in
                    let initialCap = min(8 * 1024 * 1024, max(64 * 1024, wsJSON.utf8.count * 2 + 4096))
                    return wsJSON.withCString { wsPtr in
                        passphrase.withCString { passPtr in
                            deviceLabel.withCString { lblPtr in
                                secretsDir.withCString { secPtr in
                                    Self.callSizedCAPI(
                                        symbolName: "nexus_core_workspace_seal_sync_v2",
                                        initialCapacity: initialCap
                                    ) { outB, outC, outL, errB, errC in
                                        fn(wsPtr, passPtr, lblPtr, secPtr, outB, outC, outL, errB, errC)
                                    }
                                }
                            }
                        }
                    }
                }
            },
            openSync: workspaceSymbol("nexus_core_workspace_open_sync_v2").map { sym -> OpenSyncHook in
                let fn = unsafeBitCast(sym, to: ThreeStrSizedFn.self)
                return { envJSON, passphrase, secretsDir in
                    envJSON.withCString { envPtr in
                        passphrase.withCString { passPtr in
                            secretsDir.withCString { secPtr in
                                Self.callSizedCAPI(symbolName: "nexus_core_workspace_open_sync_v2") { outB, outC, outL, errB, errC in
                                    fn(envPtr, passPtr, secPtr, outB, outC, outL, errB, errC)
                                }
                            }
                        }
                    }
                }
            },
            runtimeInfoJSON: {
                guard let sym = symbolResolver("nexus_core_runtime_info_json") else { return nil }
                let fn = unsafeBitCast(sym, to: RuntimeInfoFn.self)
                var cap = 4096
                for _ in 0..<3 {
                    var outBuf = [CChar](repeating: 0, count: cap)
                    var actual: Int = 0
                    let rc = outBuf.withUnsafeMutableBufferPointer { ptr in
                        fn(ptr.baseAddress, ptr.count, &actual)
                    }
                    if rc == 0 {
                        return Self.decodeCString(outBuf, maxBytes: actual)
                    }
                    guard rc == -4, actual > 0, actual < 4 * 1024 * 1024 else { return nil }
                    cap = actual + 64
                }
                return nil
            },
            enableTunBridge: { enabled, mtu, onOutbound in
                guard let sym = symbolResolver("nexus_core_tun_bridge_enable") else { return -1 }
                let fn = unsafeBitCast(sym, to: TunBridgeEnableFn.self)
                if enabled {
                    TunBridgeCallbackBox.shared.set(onOutbound)
                    let cb: PacketOutputFn? = onOutbound != nil ? tunBridgeOutboundTrampoline : nil
                    let rc = fn(1, mtu, cb, nil)
                    if rc != 0 { TunBridgeCallbackBox.shared.set(nil) }
                    return rc
                }
                let rc = fn(0, 0, nil, nil)
                TunBridgeCallbackBox.shared.set(nil)
                return rc
            },
            injectTunPacket: { packet in
                guard !packet.isEmpty, let sym = symbolResolver("nexus_core_tun_bridge_inject") else { return -1 }
                let fn = unsafeBitCast(sym, to: TunBridgeInjectFn.self)
                return packet.withUnsafeBytes { raw in
                    guard let base = raw.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                    return fn(base, packet.count)
                }
            }
        )
    }

    private static func callSizedCAPI(
        symbolName: String,
        initialCapacity: Int = 64 * 1024,
        _ invoke: (
            _ outBuf: UnsafeMutablePointer<CChar>?,
            _ outCap: Int,
            _ outLen: UnsafeMutablePointer<Int>,
            _ errBuf: UnsafeMutablePointer<CChar>,
            _ errCap: Int
        ) -> Int32
    ) -> (code: Int32, resultJSON: String, errorMessage: String) {
        let maxCap = 32 * 1024 * 1024
        // A null size probe still runs composition and can write secret files.
        // Give typical calls room to finish on the first attempt.
        var cap = min(initialCapacity, maxCap)
        for _ in 0..<4 {
            var needed: Int = 0
            var errBuf = [CChar](repeating: 0, count: 1024)
            var outBuf = [CChar](repeating: 0, count: cap)
            let rc = outBuf.withUnsafeMutableBufferPointer { outPtr in
                errBuf.withUnsafeMutableBufferPointer { errPtr in
                    invoke(outPtr.baseAddress, outPtr.count, &needed, errPtr.baseAddress!, errPtr.count)
                }
            }
            if rc != -4 {
                guard needed >= 0, needed < cap else { return (-1, "", "Invalid output length from \(symbolName)") }
                return (rc, decodeCString(outBuf, maxBytes: needed), decodeCString(errBuf))
            }
            guard needed >= 0, needed < maxCap else {
                return (-1, "", "Invalid buffer size from \(symbolName): \(needed)")
            }
            cap = min(maxCap, max(cap + 64, needed + 64))
        }
        return (-4, "", "Buffer sizing retries exhausted for \(symbolName)")
    }

    private static func decodeCString(_ buf: [CChar], maxBytes: Int? = nil) -> String {
        let limit = maxBytes.map { max(0, min($0, buf.count)) } ?? buf.count
        return buf.withUnsafeBytes { bytes in
            String(decoding: bytes.prefix(limit).prefix { $0 != 0 }, as: UTF8.self)
        }
    }
}
