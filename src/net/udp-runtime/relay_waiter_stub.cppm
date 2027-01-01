// Non-Linux stub for native UDP relay readiness waiter.
export module net.udp_runtime.relay_waiter;
import std;
import capy;
import corosio;

export namespace net::udp_flow::detail {
    class UdpRelayWaiter {
    public:
        explicit UdpRelayWaiter(corosio::io_context&) noexcept {}
        UdpRelayWaiter(UdpRelayWaiter const&) = delete;
        auto operator=(UdpRelayWaiter const&) -> UdpRelayWaiter& = delete;
        [[nodiscard]] auto enabled() const noexcept -> bool { return false; }
        auto add(int, std::uint64_t) noexcept -> void {}
        auto remove(int) noexcept -> void {}
        auto notify() const noexcept -> void {}
        [[nodiscard]] auto wait_ready(std::span<std::uint64_t>) -> capy::task<std::size_t> { co_return 0; }
        auto stop() noexcept -> void {}
    };
}
