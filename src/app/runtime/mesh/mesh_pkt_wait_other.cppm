// The TUN reader and other producers notify the same executor-bound wake.
export module cli.mesh_pkt_wait;
import std;
import capy;
import corosio;

export namespace cli::mesh_endpoint {
    inline constexpr auto uses_native_tun_fd() noexcept -> bool { return false; }

    class PktWaiter {
        using Wake = capy::BoundWake<corosio::io_context>;
        std::shared_ptr<Wake> wake_ = std::make_shared<Wake>();
        std::atomic_bool pending_{false}, closed_{false};
        std::optional<corosio::udp_socket> watch_;
        std::uintptr_t watched_{};

        auto watch(corosio::io_context& ctx, std::uintptr_t socket) -> bool;
    public:
        PktWaiter() = default;
        ~PktWaiter() { close(); }
        PktWaiter(PktWaiter const&) = delete;
        auto operator=(PktWaiter const&) -> PktWaiter& = delete;

        auto init(corosio::io_context& ctx) noexcept -> void { wake_->attach_if_open(ctx); }
        auto notify() noexcept -> void;
        auto wait(corosio::io_context& ctx, std::uintptr_t socket, int tun_fd,
                  std::chrono::steady_clock::time_point until, std::uint64_t tun_gen = 0) -> capy::task<bool>;
        auto cancel() noexcept -> void;
        auto close() noexcept -> void;
    };
}
