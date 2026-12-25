import Foundation
#if canImport(Darwin)
import Darwin
#endif

typealias NativeReady = @convention(c) (UnsafeMutableRawPointer?) -> Void
typealias NativeRunArgs = @convention(c) (
    Int32, UnsafePointer<UnsafeMutablePointer<CChar>?>?,
    NativeReady?, UnsafeMutableRawPointer?
) -> Int32

private final class ReadyCallback {
    let signal: @Sendable () -> Void
    init(_ signal: @escaping @Sendable () -> Void) { self.signal = signal }
}

func runNativeCore(
    _ symbol: UnsafeMutableRawPointer, args: [String], ready: @escaping @Sendable () -> Void
) -> Int32 {
    let run = unsafeBitCast(symbol, to: NativeRunArgs.self)
    let signal: NativeReady = { raw in
        guard let raw else { return }
        Unmanaged<ReadyCallback>.fromOpaque(raw).takeUnretainedValue().signal()
    }
    var argv: [UnsafeMutablePointer<CChar>?] = args.map { strdup($0) }
    defer { for arg in argv { free(arg) } }
    guard !argv.contains(where: { $0 == nil }) else { return -1 }
    argv.append(nil)
    // The C API never retains ctx after the synchronous call returns.
    let callback = ReadyCallback(ready)
    return withExtendedLifetime(callback) {
        argv.withUnsafeBufferPointer {
            run(Int32(args.count), $0.baseAddress, signal, Unmanaged.passUnretained(callback).toOpaque())
        }
    }
}
