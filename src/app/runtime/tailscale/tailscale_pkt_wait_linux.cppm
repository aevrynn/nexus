// Linux epoll-backed packet-loop waiter for Tailscale endpoints.
export module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

export namespace cli::tailscale_endpoint {
    inline constexpr auto uses_native_tun_fd() noexcept -> bool { return true; }
    class PktWaiter {
        std::mutex wake_mu_;
        int ep_ = -1, wake_rd_ = -1, wake_wr_ = -1;
        std::array<int, 2> watched_{-1, -1};
        std::uint64_t watched_tun_gen_{0};
        std::atomic_bool closed_{false};
        std::optional<corosio::posix_stream_descriptor> desc_;
    public:
        PktWaiter();
        ~PktWaiter();
        PktWaiter(PktWaiter const&) = delete;
        auto operator=(PktWaiter const&) -> PktWaiter& = delete;

        auto init(corosio::io_context& ctx) noexcept -> void;
        auto notify() noexcept -> void;
        auto wait(corosio::io_context& ctx, std::array<int, 2> fds,
                  std::chrono::steady_clock::time_point until, std::uint64_t tun_gen = 0) -> capy::task<bool>;
        auto cancel() noexcept -> void;
        auto close() noexcept -> void;
    };
}
