// Generic POSIX event-driven packet-loop waiter for Tailscale endpoints.
export module cli.tailscale_pkt_wait;
import std;
import capy;
import corosio;

export namespace cli::tailscale_endpoint {
    inline constexpr auto uses_native_tun_fd() noexcept -> bool { return false; }
    class PktWaiter {
        std::mutex wake_mu_;
        int wake_rd_ = -1, wake_wr_ = -1;
        std::array<int, 2> watched_{-1, -1};
        std::uint64_t watched_tun_gen_{0};
        std::optional<corosio::posix_stream_descriptor> wake_desc_;
        std::array<std::optional<corosio::posix_stream_descriptor>, 2> fd_desc_;
        std::atomic_bool closed_{false};

        auto sync_fd(corosio::io_context& ctx, std::size_t idx, int fd, bool force_reset = false) noexcept -> void;
        auto drain_wake() noexcept -> void;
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
