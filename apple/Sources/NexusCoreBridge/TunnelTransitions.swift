import Foundation

/// NetworkExtension calls start synchronously and stop asynchronously. Publish each
/// transition under the lock before returning, then await the previous task outside it.
/// Each task owns its cleanup, so a stop during setup releases resources exactly once.
final class TunnelTransitions: @unchecked Sendable {
    private let lock = NSLock()
    private var tail: Task<Bool, Never>?
    private var requested: UUID?

    func start(
        operation: @escaping @Sendable () async throws -> Void,
        cleanup: @escaping @Sendable () async -> Void,
        completion: @escaping @Sendable ((any Error)?) -> Void
    ) {
        let accepted = lock.withLock {
            guard requested == nil else { return false }
            let id = UUID()
            requested = id
            let previous = tail
            tail = Task {
                _ = await previous?.value
                do {
                    try Task.checkCancellation()
                    try await operation()
                    try Task.checkCancellation()
                    completion(nil)
                    return true
                } catch {
                    await cleanup()
                    lock.withLock {
                        if requested == id { requested = nil }
                    }
                    completion(error)
                    return false
                }
            }
            return true
        }
        if !accepted { completion(EmbeddedCoreError.alreadyRunning) }
    }

    func stop(_ cleanup: @escaping @Sendable () async -> Void) async {
        let (startup, stopping) = lock.withLock { () -> (Task<Bool, Never>?, Task<Bool, Never>?) in
            guard requested != nil else { return (nil, tail) }
            requested = nil
            let previous = tail
            tail = Task {
                if await previous?.value == true { await cleanup() }
                return false
            }
            return (previous, tail)
        }
        // Cancellation handlers may call back into the provider.
        startup?.cancel()
        _ = await stopping?.value
    }
}
