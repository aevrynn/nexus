// Event-driven readiness waiter for native UDP relay sockets (Linux).
export module net.udp_runtime.relay_waiter;
import std;
import containers.flat_hash_map;
import capy;
import corosio;

export namespace net::udp_flow::detail {
    class UdpRelayWaiter {
        int ep_ = -1;
        int wake_efd_ = -1;
        std::optional<corosio::posix_stream_descriptor> desc_;
        containers::FlatHashMap<int, std::uint64_t> fds_;
        bool stopped_ = false;
    public:
        explicit UdpRelayWaiter(corosio::io_context& ctx);
        ~UdpRelayWaiter();
        UdpRelayWaiter(UdpRelayWaiter const&) = delete;
        auto operator=(UdpRelayWaiter const&) -> UdpRelayWaiter& = delete;

        [[nodiscard]] auto enabled() const noexcept -> bool;
        auto add(int fd, std::uint64_t key) noexcept -> void;
        auto remove(int fd) noexcept -> void;
        auto notify() const noexcept -> void;
        [[nodiscard]] auto wait_ready(std::span<std::uint64_t> out) -> capy::task<std::size_t>;
        auto stop() noexcept -> void;
    };
}
