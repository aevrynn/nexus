// Windows Wintun read-event + executor-posted async wakeup helper for the TUN pump loop.
export module cli.tun_event_wait;
import std;
import capy;
import corosio;
import udp;

export namespace cli::tun_enabled {
    struct UdpWatchKey {
        bool is_v6 = false;
        bool is_alias = false;
        udp::FlowId flow = 0;
    };

    class TunEventWait {
        struct SharedState {
            std::shared_ptr<capy::BoundWake<corosio::io_context>> wake =
                std::make_shared<capy::BoundWake<corosio::io_context>>();
            corosio::io_context* io = nullptr;
            std::atomic_bool stopped{false};
            bool in_flight = false;
        };

        mutable std::mutex state_mu_;
        corosio::io_context* io_ = nullptr;
        std::shared_ptr<SharedState> state_;
        void* arm_ev_ = nullptr;
        void* stop_ev_ = nullptr;
        std::thread rx_thread_;
    public:
        TunEventWait() noexcept = default;
        TunEventWait(TunEventWait const&) = delete;
        auto operator=(TunEventWait const&) -> TunEventWait& = delete;
        ~TunEventWait();

        auto start(corosio::io_context& io, int, int = -1, void* read_wait_handle = nullptr) -> void;
        auto stop_uring() noexcept -> void {}
        auto watch_policy(int) noexcept -> void {}
        [[nodiscard]] auto has_policy_watch() const noexcept -> bool { return false; }
        [[nodiscard]] auto take_policy_ready() const noexcept -> bool { return false; }
        auto notify_async() const noexcept -> void;
        auto wake_local() noexcept -> void;
        auto drain_wake() noexcept -> void;
        auto arm(bool watch_udp = true) -> void;
        [[nodiscard]] auto has_udp_epoll() const noexcept -> bool { return false; }
        auto watch_udp(std::array<int, 2>, UdpWatchKey) -> void {}
        auto unwatch_udp(std::array<int, 2>) noexcept -> void {}

        template<class Fn>
        auto drain_ready_udp(Fn&&) -> void {}

        auto stop() noexcept -> void;
    };
}
