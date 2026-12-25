import Foundation
import XCTest
@testable import NexusCoreBridge

final class TunnelLifecycleTests: XCTestCase {
    func testStopDuringSetupCleansUpOnceAndAllowsRestart() async {
        let transitions = TunnelTransitions()
        let entered = AsyncStream<Void>.makeStream()
        let paused = AsyncStream<Void>.makeStream()
        let events = AsyncStream<String>.makeStream()
        transitions.start(
            operation: {
                entered.continuation.finish()
                for await _ in paused.stream { }
            },
            cleanup: { events.continuation.yield("cleanup") },
            completion: { error in
                events.continuation.yield(error is CancellationError ? "cancelled" : "unexpected")
            }
        )
        for await _ in entered.stream { }
        transitions.start(
            operation: { XCTFail("duplicate startup") },
            cleanup: { XCTFail("duplicate cleanup") },
            completion: { error in
                XCTAssertEqual(error as? EmbeddedCoreError, .alreadyRunning)
            }
        )
        await transitions.stop { XCTFail("a cancelled startup owns its cleanup") }
        await transitions.stop { XCTFail("duplicate stop") }
        let ready = AsyncStream<Void>.makeStream()
        transitions.start(
            operation: { events.continuation.yield("start") },
            cleanup: { XCTFail("successful setup must not roll back") },
            completion: { error in
                XCTAssertNil(error)
                ready.continuation.finish()
            }
        )
        for await _ in ready.stream { }
        await transitions.stop { events.continuation.yield("stop") }
        events.continuation.finish()
        var order: [String] = []
        for await event in events.stream { order.append(event) }
        XCTAssertEqual(order, ["cleanup", "cancelled", "start", "stop"])
    }

    func testRestartWaitsForPreviousStop() async {
        let transitions = TunnelTransitions()
        let started = AsyncStream<Void>.makeStream()
        let stopping = AsyncStream<Void>.makeStream()
        let release = AsyncStream<Void>.makeStream()
        let resumed = AsyncStream<Void>.makeStream()
        let events = AsyncStream<String>.makeStream()
        transitions.start(operation: {}, cleanup: {}, completion: { _ in started.continuation.finish() })
        for await _ in started.stream { }
        let stop = Task {
            await transitions.stop {
                stopping.continuation.finish()
                for await _ in release.stream { }
                events.continuation.yield("closed")
            }
        }
        for await _ in stopping.stream { }
        transitions.start(
            operation: { events.continuation.yield("reopened") },
            cleanup: {},
            completion: { _ in resumed.continuation.finish() }
        )
        release.continuation.finish()
        await stop.value
        for await _ in resumed.stream { }
        events.continuation.finish()
        var order: [String] = []
        for await event in events.stream { order.append(event) }
        XCTAssertEqual(order, ["closed", "reopened"])
        await transitions.stop {}
    }

    func testNativeReadyCallbackAndWorkerExit() async throws {
        let bridge = EmbeddedCoreBridge(hooks: EmbeddedCoreHooks(
            version: { "test" },
            runArgs: { args, ready in
                let native: NativeRunArgs = { argc, argv, callback, ctx in
                    guard argc > 0, let argv, let name = argv[0], String(cString: name) == "run",
                          argv[Int(argc)] == nil, let callback else { return 11 }
                    callback(ctx)
                    return 23
                }
                return runNativeCore(unsafeBitCast(native, to: UnsafeMutableRawPointer.self), args: args, ready: ready)
            },
            checkConfig: { _ in 0 }, requestStop: {}, requestReload: {}
        ))
        try await bridge.start(launchConfig: PacketTunnelLaunchConfig(configRelativePath: "config.kdl"))
        let exit = await bridge.unexpectedExit()
        XCTAssertEqual(exit, 23)
        let state = await bridge.currentState()
        XCTAssertEqual(state, .idle)
    }
}
