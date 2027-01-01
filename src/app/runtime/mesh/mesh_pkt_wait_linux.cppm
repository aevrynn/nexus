// The same nonblocking descriptor watches drive Linux and Android endpoints.
export module cli.mesh_pkt_wait;
import std;
import capy;
import corosio;
import net.packet_activity;

export namespace cli::mesh_endpoint {
    inline constexpr auto uses_native_tun_fd() noexcept -> bool { return true; }
    class PktWaiter {
        net::PacketFdWait activity_;
        std::array<int, 2> watched_{-1, -1};
        std::uint64_t watched_tun_gen_{0};
        std::atomic_bool ready_{false}, closed_{false};
    public:
        PktWaiter() = default;
        PktWaiter(PktWaiter const&) = delete;
        auto operator=(PktWaiter const&) -> PktWaiter& = delete;

        auto init(corosio::io_context& ctx) noexcept -> void;
        auto notify() noexcept -> void;
        auto wait(corosio::io_context& ctx, std::uintptr_t socket, int tun_fd,
                  std::chrono::steady_clock::time_point until, std::uint64_t tun_gen = 0) -> capy::task<bool>;
        auto cancel() noexcept -> void;
        auto close() noexcept -> void;
    };
}
