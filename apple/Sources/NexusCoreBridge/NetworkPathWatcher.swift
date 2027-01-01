import Foundation
#if canImport(Network)
import Network
#endif

public struct AppleNetworkSnapshot: Sendable, Equatable {
    public let interfaceName: String?
    public let interfaceIndex: Int
    public let isExpensive: Bool
    public let isConstrained: Bool
    public let hasConnectivity: Bool

    public init(
        interfaceName: String?,
        interfaceIndex: Int,
        isExpensive: Bool,
        isConstrained: Bool,
        hasConnectivity: Bool
    ) {
        self.interfaceName = interfaceName
        self.interfaceIndex = interfaceIndex
        self.isExpensive = isExpensive
        self.isConstrained = isConstrained
        self.hasConnectivity = hasConnectivity
    }
}

/// Watches the active non-TUN physical interface via Apple Network.framework NWPathMonitor.
/// Excludes packet tunnels from every fallback to avoid self-triggered changes.
///
/// Concurrency invariant (`@unchecked Sendable`):
/// All mutable properties are exclusively
/// accessed on the private serial `queue`. Replace with `Mutex` when deployment raises to macOS 15+.
public final class NetworkPathWatcher: @unchecked Sendable {
    private let queue = DispatchQueue(label: "org.nexus.apple.network-watcher")
    private var ignoredInterfaces: Set<String> = []
    private var lastSnapshot: AppleNetworkSnapshot?
    private var subscription: UUID?
    private var finish: (@Sendable () -> Void)?

    #if canImport(Network)
    private var monitor: NWPathMonitor?
    #endif

    public init() {}

    public func registerMyInterface(_ name: String) {
        queue.async { [weak self] in self?.ignoredInterfaces.insert(name) }
    }

    public func start(onChange: @escaping @Sendable (AppleNetworkSnapshot) -> Void) {
        start(id: UUID(), onChange: onChange, onFinish: nil)
    }

    private func start(
        id: UUID, onChange: @escaping @Sendable (AppleNetworkSnapshot) -> Void,
        onFinish: (@Sendable () -> Void)?
    ) {
        queue.async { [weak self] in
            guard let self else { onFinish?(); return }
            self.endSubscription()
            self.subscription = id
            self.finish = onFinish
            #if canImport(Network)
            let m = NWPathMonitor()
            m.pathUpdateHandler = { [weak self] path in
                guard let self, self.subscription == id else { return }
                let candidates = path.availableInterfaces.lazy.filter { iface in
                    !iface.name.hasPrefix("utun") && !self.ignoredInterfaces.contains(iface.name)
                }
                let primary = candidates.first { iface in
                    iface.type != .other && path.usesInterfaceType(iface.type)
                } ?? candidates.first { $0.type != .other } ?? candidates.first

                let next = AppleNetworkSnapshot(
                    interfaceName: primary?.name,
                    interfaceIndex: primary?.index ?? -1,
                    isExpensive: path.isExpensive,
                    isConstrained: path.isConstrained,
                    hasConnectivity: path.status == .satisfied
                )
                if next != self.lastSnapshot {
                    self.lastSnapshot = next
                    onChange(next)
                }
            }
            m.start(queue: self.queue)
            self.monitor = m
            #endif
        }
    }

    /// Structured AsyncStream interface with automatic NWPathMonitor cancellation on termination.
    public func updates() -> AsyncStream<AppleNetworkSnapshot> {
        let id = UUID()
        return AsyncStream(bufferingPolicy: .bufferingNewest(1)) { continuation in
            continuation.onTermination = { [weak self] _ in self?.stop(id: id) }
            start(id: id, onChange: { continuation.yield($0) }, onFinish: { continuation.finish() })
        }
    }

    public func stop() { stop(id: nil) }

    private func stop(id: UUID?) {
        queue.async { [weak self] in
            guard let self, id == nil || self.subscription == id else { return }
            self.endSubscription()
            if id == nil { self.ignoredInterfaces.removeAll() }
        }
    }

    private func endSubscription() {
        subscription = nil
        lastSnapshot = nil
        #if canImport(Network)
        monitor?.cancel()
        monitor = nil
        #endif
        finish?()
        finish = nil
    }
}
