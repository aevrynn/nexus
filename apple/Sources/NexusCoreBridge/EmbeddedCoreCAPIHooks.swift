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
            let fn: @convention(c) () -> UnsafePointer<CChar>? = NexusCoreC.nexus_core_version
            return cFuncPtr(fn)
        case "nexus_core_run_args":
            let fn: @convention(c) (Int32, UnsafePointer<UnsafeMutablePointer<CChar>?>?) -> Int32 = NexusCoreC.nexus_core_run_args
            return cFuncPtr(fn)
        case "nexus_core_check_config":
            let fn: @convention(c) (UnsafePointer<CChar>?) -> Int32 = NexusCoreC.nexus_core_check_config
            return cFuncPtr(fn)
        case "nexus_core_request_stop":
            let fn: @convention(c) () -> Void = NexusCoreC.nexus_core_request_stop
            return cFuncPtr(fn)
        case "nexus_core_request_reload":
            let fn: @convention(c) () -> Void = NexusCoreC.nexus_core_request_reload
            return cFuncPtr(fn)
        case "nexus_core_request_network_change":
            let fn: @convention(c) () -> Void = NexusCoreC.nexus_core_request_network_change
            return cFuncPtr(fn)
        case "nexus_core_is_running":
            let fn: @convention(c) () -> Int32 = NexusCoreC.nexus_core_is_running
            return cFuncPtr(fn)
        case "nexus_core_set_protect_fd_callback":
            let fn: @convention(c) (nexus_protect_fd_fn?, UnsafeMutableRawPointer?) -> Void = NexusCoreC.nexus_core_set_protect_fd_callback
            return cFuncPtr(fn)
        case "nexus_core_set_tun_fd":
            let fn: @convention(c) (Int32, Int32, Int32) -> Void = NexusCoreC.nexus_core_set_tun_fd
            return cFuncPtr(fn)
        case "nexus_core_tun_bridge_enable":
            let fn: @convention(c) (Int32, UInt16, nexus_packet_output_fn?, UnsafeMutableRawPointer?) -> Int32 = NexusCoreC.nexus_core_tun_bridge_enable
            return cFuncPtr(fn)
        case "nexus_core_tun_bridge_inject":
            let fn: @convention(c) (UnsafePointer<UInt8>?, Int) -> Int32 = NexusCoreC.nexus_core_tun_bridge_inject
            return cFuncPtr(fn)
        case "nexus_core_tun_bridge_pop_outbound":
            let fn: @convention(c) (UnsafeMutablePointer<UInt8>?, Int, UnsafeMutablePointer<Int>?) -> Int32 = NexusCoreC.nexus_core_tun_bridge_pop_outbound
            return cFuncPtr(fn)
        case "nexus_core_build_features":
            let fn: @convention(c) () -> UnsafePointer<CChar>? = NexusCoreC.nexus_core_build_features
            return cFuncPtr(fn)
        case "nexus_core_check_config_text":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_check_config_text
            return cFuncPtr(fn)
        case "nexus_core_convert_config":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_convert_config
            return cFuncPtr(fn)
        case "nexus_core_set_system_proxy":
            let fn: @convention(c) (Int32, UnsafePointer<CChar>?, UInt16, UInt16, UnsafePointer<CChar>?) -> Int32 = NexusCoreC.nexus_core_set_system_proxy
            return cFuncPtr(fn)
        case "nexus_core_runtime_info_json":
            let fn: @convention(c) (UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?) -> Int32 = NexusCoreC.nexus_core_runtime_info_json
            return cFuncPtr(fn)
        case "nexus_core_compose_workspace":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_compose_workspace
            return cFuncPtr(fn)
        case "nexus_core_workspace_refresh_subscription":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int64, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_workspace_refresh_subscription
            return cFuncPtr(fn)
        case "nexus_core_compose_raw_kdl_override":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int32, Int32, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_compose_raw_kdl_override
            return cFuncPtr(fn)
        case "nexus_core_workspace_export_share":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_workspace_export_share
            return cFuncPtr(fn)
        case "nexus_core_workspace_import_share":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_workspace_import_share
            return cFuncPtr(fn)
        case "nexus_core_workspace_seal_sync":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_workspace_seal_sync
            return cFuncPtr(fn)
        case "nexus_core_workspace_open_sync":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_workspace_open_sync
            return cFuncPtr(fn)
        case "nexus_core_workspace_seal_sync_v2":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_workspace_seal_sync_v2
            return cFuncPtr(fn)
        case "nexus_core_workspace_open_sync_v2":
            let fn: @convention(c) (UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?, UnsafeMutablePointer<CChar>?, Int) -> Int32 = NexusCoreC.nexus_core_workspace_open_sync_v2
            return cFuncPtr(fn)
        default:
            return nil
        }
    }
    #endif

    /// Default resolver checking linked `NexusCoreC` (self-contained XCFramework) symbols first,
    /// then `RTLD_DEFAULT` (`dlsym`) for dynamically or statically exported `include/nexus/core_c_api.h` symbols.
    static func defaultCAPISymbolResolver(_ symbolName: String) -> UnsafeMutableRawPointer? {
        #if canImport(NexusCoreC)
        if let direct = staticLinkedCAPISymbol(symbolName) {
            return direct
        }
        #endif
        #if canImport(Darwin)
        // On Darwin, RTLD_DEFAULT is ((void *)-2).
        let rtldDefault = UnsafeMutableRawPointer(bitPattern: -2)
        return symbolName.withCString { Darwin.dlsym(rtldDefault, $0) }
        #elseif canImport(Glibc)
        return symbolName.withCString { Glibc.dlsym(nil, $0) }
        #else
        _ = symbolName
        return nil
        #endif
    }

    /// Returns `true` when embedded compose hooks are registered or `nexus_core_compose_workspace`
    /// is linked into the current process.
    static func isEmbeddedCAPIAvailable(
        symbolResolver: EmbeddedCAPISymbolResolver = EmbeddedCoreHooks.defaultCAPISymbolResolver
    ) -> Bool {
        if let registered = RegisteredEmbeddedHooksBox.shared.get(), registered.composeWorkspace != nil {
            return true
        }
        return symbolResolver("nexus_core_compose_workspace") != nil
    }

    /// Production iOS / Network Extension embedded C-ABI `EmbeddedCoreHooks` binding all symbols in
    /// `include/nexus/core_c_api.h` (including `-4` buffer-sizing Workspace v2 compose, refresh,
    /// raw-KDL override, share, and sync APIs) without requiring a subprocess.
    static func embeddedCAPI(
        useRegisteredOverride: Bool = true,
        symbolResolver: @escaping EmbeddedCAPISymbolResolver = EmbeddedCoreHooks.defaultCAPISymbolResolver
    ) -> EmbeddedCoreHooks {
        if useRegisteredOverride, let registered = RegisteredEmbeddedHooksBox.shared.get() {
            return registered
        }

        typealias VersionFn = @convention(c) () -> UnsafePointer<CChar>?
        typealias RunArgsFn = @convention(c) (Int32, UnsafePointer<UnsafeMutablePointer<CChar>?>?) -> Int32
        typealias CheckConfigFn = @convention(c) (UnsafePointer<CChar>?) -> Int32
        typealias VoidFn = @convention(c) () -> Void
        typealias IsRunningFn = @convention(c) () -> Int32
        typealias PacketOutputFn = @convention(c) (UnsafePointer<UInt8>?, Int, UnsafeMutableRawPointer?) -> Void
        typealias TunBridgeEnableFn = @convention(c) (Int32, UInt16, PacketOutputFn?, UnsafeMutableRawPointer?) -> Int32
        typealias TunBridgeInjectFn = @convention(c) (UnsafePointer<UInt8>?, Int) -> Int32
        typealias RuntimeInfoFn = @convention(c) (UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?) -> Int32
        typealias ComposeWorkspaceFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias RefreshSubFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int64,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias ComposeRawFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?, Int32, Int32,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias TwoStrSizedFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias ThreeStrSizedFn = @convention(c) (
            UnsafePointer<CChar>?, UnsafePointer<CChar>?, UnsafePointer<CChar>?,
            UnsafeMutablePointer<CChar>?, Int, UnsafeMutablePointer<Int>?,
            UnsafeMutablePointer<CChar>?, Int
        ) -> Int32
        typealias FourStrSizedFn = @convention(c) (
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
            runArgs: { args in
                guard let sym = symbolResolver("nexus_core_run_args") else { return -1 }
                let fn = unsafeBitCast(sym, to: RunArgsFn.self)
                var duped: [UnsafeMutablePointer<CChar>?] = args.map { str in
                    let utf8 = Array(str.utf8CString)
                    let buf = UnsafeMutablePointer<CChar>.allocate(capacity: utf8.count)
                    buf.initialize(from: utf8, count: utf8.count)
                    return buf
                }
                duped.append(nil)
                defer {
                    for p in duped { p?.deallocate() }
                }
                return duped.withUnsafeBufferPointer { buf in
                    fn(Int32(args.count), buf.baseAddress)
                }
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
            isRunning: {
                guard let sym = symbolResolver("nexus_core_is_running") else { return false }
                return unsafeBitCast(sym, to: IsRunningFn.self)() != 0
            },
            requestNetworkChange: {
                guard let sym = symbolResolver("nexus_core_request_network_change") else { return }
                unsafeBitCast(sym, to: VoidFn.self)()
            },
            composeWorkspace: { wsJSON, hostJSON, secretsDir, activeProfileID in
                guard let sym = symbolResolver("nexus_core_compose_workspace") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_compose_workspace")
                }
                let fn = unsafeBitCast(sym, to: ComposeWorkspaceFn.self)
                return wsJSON.withCString { wsPtr in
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
            },
            refreshSubscription: { wsJSON, subID, payload, format, nowMs in
                guard let sym = symbolResolver("nexus_core_workspace_refresh_subscription") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_refresh_subscription")
                }
                let fn = unsafeBitCast(sym, to: RefreshSubFn.self)
                return wsJSON.withCString { wsPtr in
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
            },
            composeRawKdlOverride: { rawKdl, hostJSON, secretsDir, wsJSON, untrusted, overrideDns in
                guard let sym = symbolResolver("nexus_core_compose_raw_kdl_override") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_compose_raw_kdl_override")
                }
                let fn = unsafeBitCast(sym, to: ComposeRawFn.self)
                return rawKdl.withCString { rawPtr in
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
            },
            exportShare: { wsJSON, entityIDs in
                guard let sym = symbolResolver("nexus_core_workspace_export_share") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_export_share")
                }
                let fn = unsafeBitCast(sym, to: TwoStrSizedFn.self)
                let csv = entityIDs.joined(separator: ",")
                return wsJSON.withCString { wsPtr in
                    csv.withCString { csvPtr in
                        Self.callSizedCAPI(symbolName: "nexus_core_workspace_export_share") { outB, outC, outL, errB, errC in
                            fn(wsPtr, csvPtr, outB, outC, outL, errB, errC)
                        }
                    }
                }
            },
            importShare: { wsJSON, uri, subID in
                guard let sym = symbolResolver("nexus_core_workspace_import_share") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_import_share")
                }
                let fn = unsafeBitCast(sym, to: ThreeStrSizedFn.self)
                return wsJSON.withCString { wsPtr in
                    uri.withCString { uriPtr in
                        subID.withCString { subPtr in
                            Self.callSizedCAPI(symbolName: "nexus_core_workspace_import_share") { outB, outC, outL, errB, errC in
                                fn(wsPtr, uriPtr, subPtr, outB, outC, outL, errB, errC)
                            }
                        }
                    }
                }
            },
            sealSync: { wsJSON, passphrase, deviceLabel, secretsDir in
                guard let sym = symbolResolver("nexus_core_workspace_seal_sync_v2") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_seal_sync_v2")
                }
                let fn = unsafeBitCast(sym, to: FourStrSizedFn.self)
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
            },
            openSync: { envJSON, passphrase, secretsDir in
                guard let sym = symbolResolver("nexus_core_workspace_open_sync_v2") else {
                    return (-1, "", "Embedded symbol unavailable: nexus_core_workspace_open_sync_v2")
                }
                let fn = unsafeBitCast(sym, to: ThreeStrSizedFn.self)
                return envJSON.withCString { envPtr in
                    passphrase.withCString { passPtr in
                        secretsDir.withCString { secPtr in
                            Self.callSizedCAPI(symbolName: "nexus_core_workspace_open_sync_v2") { outB, outC, outL, errB, errC in
                                fn(envPtr, passPtr, secPtr, outB, outC, outL, errB, errC)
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
        initialCapacity: Int = 0,
        _ invoke: (
            _ outBuf: UnsafeMutablePointer<CChar>?,
            _ outCap: Int,
            _ outLen: UnsafeMutablePointer<Int>,
            _ errBuf: UnsafeMutablePointer<CChar>,
            _ errCap: Int
        ) -> Int32
    ) -> (code: Int32, resultJSON: String, errorMessage: String) {
        let maxCap = 32 * 1024 * 1024
        var cap = max(0, min(initialCapacity, maxCap))
        for _ in 0..<4 {
            var needed: Int = 0
            var errBuf = [CChar](repeating: 0, count: 1024)
            let rc: Int32
            let output: String
            if cap == 0 {
                rc = errBuf.withUnsafeMutableBufferPointer { errPtr in
                    invoke(nil, 0, &needed, errPtr.baseAddress!, errPtr.count)
                }
                output = ""
            } else {
                var outBuf = [CChar](repeating: 0, count: cap)
                rc = outBuf.withUnsafeMutableBufferPointer { outPtr in
                    errBuf.withUnsafeMutableBufferPointer { errPtr in
                        invoke(outPtr.baseAddress, outPtr.count, &needed, errPtr.baseAddress!, errPtr.count)
                    }
                }
                output = rc == -4 ? "" : decodeCString(outBuf, maxBytes: needed)
            }
            if rc != -4 {
                return (rc, output, decodeCString(errBuf))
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
        let prefix = buf.prefix(limit).prefix { $0 != 0 }
        return String(decoding: prefix.map { UInt8(bitPattern: $0) }, as: UTF8.self)
    }
}
