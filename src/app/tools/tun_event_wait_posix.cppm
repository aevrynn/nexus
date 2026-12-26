// POSIX event-driven descriptor wake helper for the TUN pump loop (Linux epoll + non-Linux POSIX).
export module cli.tun_event_wait;
import std;
import containers.flat_hash_map;
import corosio;
import udp;

export namespace cli::tun_enabled {
    struct UdpWatchKey {
        bool is_v6 = false;
        bool is_alias = false;
        udp::FlowId flow = 0;
    };

    class TunEventWait {
        struct Watcher {
            std::optional<corosio::posix_stream_descriptor> desc;
            bool in_flight = false;
        };
        struct SharedState {
            corosio::io_context* io = nullptr;
            std::atomic_bool stopped{false};
            std::atomic_bool uring_stopped{false};
            std::atomic_bool wake_pipe_ready{false};
            std::atomic_bool policy_ready{false};
            std::array<Watcher, 5> watchers{};
        };

        std::shared_ptr<SharedState> state_;
        corosio::io_context* io_ = nullptr;
        int wake_rd_ = -1, wake_wr_ = -1;
        int tun_dup_ = -1;
        int uring_dup_ = -1;
        mutable std::mutex wake_mu_;
        mutable std::atomic_bool wake_written_{false};
        int udp_ep_ = -1;
        std::size_t udp_next_ = 0;
        bool udp_epoll_degraded_ = false;
        containers::FlatHashMap<int, UdpWatchKey> udp_map_;

        auto init_watcher(std::size_t idx, int raw_fd) -> bool;
        auto arm_one(std::size_t idx) -> void;
        auto start_platform_watchers(int uring_fd) -> void;
        auto stop_platform_watchers(bool had_state) noexcept -> void;
        [[nodiscard]] auto drain_ready_udp_batch(std::span<UdpWatchKey> out) -> std::size_t;
    public:
        TunEventWait() noexcept;
        TunEventWait(TunEventWait const&) = delete;
        auto operator=(TunEventWait const&) -> TunEventWait& = delete;
        ~TunEventWait();

        auto start(corosio::io_context& io, int tun_fd, int uring_fd = -1, void* = nullptr) -> void;
        auto stop_uring() noexcept -> void;
        auto watch_policy(int fd) -> void;
        [[nodiscard]] auto has_policy_watch() const noexcept -> bool { return state_ && state_->watchers[4].desc.has_value(); }
        [[nodiscard]] auto take_policy_ready() noexcept -> bool {
            return state_ && state_->policy_ready.exchange(false, std::memory_order_acq_rel);
        }
        auto notify_async() const noexcept -> void;
        auto wake_local() noexcept -> void;
        auto drain_wake() noexcept -> void;
        auto arm(bool watch_udp = true) -> void;
        [[nodiscard]] auto has_udp_epoll() const noexcept -> bool;
        auto watch_udp(std::array<int, 2> fds, UdpWatchKey key) -> void;
        auto unwatch_udp(std::array<int, 2> fds) noexcept -> void;

        template<class Fn>
        auto drain_ready_udp(Fn&& fn) -> void {
            std::array<UdpWatchKey, 64> batch{};
            std::size_t const n = drain_ready_udp_batch(batch);
            if (udp_next_ >= n) udp_next_ = 0;
            for (std::size_t i = 0; i < n; ++i) {
                auto const current = udp_next_;
                if (++udp_next_ == n) udp_next_ = 0;
                if (!fn(batch[current])) break;
            }
        }

        auto stop() noexcept -> void;
    };
}
